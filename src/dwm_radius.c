// (C) 2026 Noverse (nohuto)
// https://github.com/nohuto
// https://discord.noverse.dev

#include <windows.h>
#include <aclapi.h>
#include <tlhelp32.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _M_X64
#error "dwm_radius patches x64 code and must be built for x64"
#endif

#define ARRAY_COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define MAX_RADIUS 64
#define MAX_SITES 8
#define MAX_CHAIN_DEPTH 8
#define MAX_IMAGE_SIZE (64u * 1024u * 1024u)
#define SLOT_SIZE (2 * sizeof(float))

enum
{
    WINDOW,
    SMALL
};

static const uint32_t stock_bits[] = {0x41000000u, 0x40800000u};
static const float stock_radius[] = {8.0f, 4.0f};

static const wchar_t no_original[] = L"is patched but has no original backup, restore it with sfc /scannow";

static const struct
{
    const char* bytes;
    const char* mask;
    DWORD call;
} patterns[] = {
    {"\x48\x83\xEC\x28\xE8\x00\x00\x00\x00\x83\xE8\x02\x74\x00\x83\xE8\x01\x74\x00\x83\xF8\x01\x74\x00\x0F\x57\xC0",
     "xxxxx????xxxx?xxxx?xxxx?xxx",
     4},
    {"\x48\x83\xEC\x38\x0F\x29\x74\x24\x20\x0F\x57\xF6\xE8\x00\x00\x00\x00\x83\xE8\x02",
     "xxxxxxxxxxxxx????xxx",
     12},
};

typedef struct
{
    BYTE* data;
    DWORD size;
} IMAGE;

typedef struct
{
    const IMAGE* image;
    const IMAGE_NT_HEADERS64* nt;
    const IMAGE_SECTION_HEADER* sections;
    const IMAGE_SECTION_HEADER* text;
    const IMAGE_RUNTIME_FUNCTION_ENTRY* functions;
    DWORD function_count;
} PE;

typedef struct
{
    DWORD text_size_offset;
    DWORD text_rva;
    DWORD slot_offset;
    DWORD slot_rva;

    struct
    {
        DWORD offset;
        DWORD rva;
        int kind;
    } sites[MAX_SITES];

    unsigned site_count;
} LAYOUT;

static wchar_t dwm_path[MAX_PATH];
static wchar_t backup_path[MAX_PATH];
static wchar_t staged_path[MAX_PATH];
static wchar_t replaced_path[MAX_PATH];

static bool fail(DWORD error, const wchar_t* what, const wchar_t* path)
{
    wchar_t message[256] = L"";
    if (error != 0)
    {
        DWORD length = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, error, 0, message, ARRAY_COUNT(message), NULL);
        while (length != 0 && (message[length - 1] == L'\r' || message[length - 1] == L'\n'))
        {
            message[--length] = L'\0';
        }
        fwprintf(stderr, L"[!] %ls%ls%ls failed with error %lu: %ls\n", what, path ? L" " : L"", path ? path : L"", error, message);
    }
    else
    {
        fwprintf(stderr, L"[!] %ls%ls%ls\n", path ? path : L"", path ? L" " : L"", what);
    }
    return false;
}

static int32_t read_i32(const BYTE* at)
{
    int32_t value;
    memcpy(&value, at, sizeof(value));
    return value;
}

static bool in_bounds(const IMAGE* image, uint64_t offset, uint64_t size)
{
    return offset <= image->size && size <= image->size - offset;
}

static bool load(const wchar_t* path, IMAGE* image, bool optional)
{
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (file == INVALID_HANDLE_VALUE)
    {
        DWORD error = GetLastError();
        return (optional && error == ERROR_FILE_NOT_FOUND) || fail(error, L"Opening", path);
    }
    LARGE_INTEGER size;
    DWORD read = 0;
    SetLastError(ERROR_BAD_EXE_FORMAT);
    bool ok = GetFileSizeEx(file, &size) && size.QuadPart >= (LONGLONG)sizeof(IMAGE_DOS_HEADER) &&
              size.QuadPart <= MAX_IMAGE_SIZE && (image->data = malloc((size_t)size.QuadPart)) != NULL &&
              ReadFile(file, image->data, (DWORD)size.QuadPart, &read, NULL) && read == (DWORD)size.QuadPart;
    DWORD error = GetLastError();
    CloseHandle(file);
    if (!ok)
    {
        free(image->data);
        image->data = NULL;
        return fail(error ? error : ERROR_BAD_EXE_FORMAT, L"Reading", path);
    }
    image->size = read;
    return true;
}

static DWORD build_stamp(const IMAGE* image)
{
    DWORD header = (DWORD)read_i32(image->data + offsetof(IMAGE_DOS_HEADER, e_lfanew));
    return in_bounds(image, (uint64_t)header + 8, sizeof(DWORD)) ? (DWORD)read_i32(image->data + header + 8) : 0;
}

static bool rva_offset(const PE* pe, DWORD rva, DWORD size, DWORD* offset)
{
    for (WORD i = 0; i < pe->nt->FileHeader.NumberOfSections; i++)
    {
        const IMAGE_SECTION_HEADER* section = &pe->sections[i];
        DWORD mapped = min(section->Misc.VirtualSize, section->SizeOfRawData);
        if (rva >= section->VirtualAddress && (uint64_t)rva - section->VirtualAddress + size <= mapped)
        {
            uint64_t at = (uint64_t)section->PointerToRawData + (rva - section->VirtualAddress);
            *offset = (DWORD)at;
            return in_bounds(pe->image, at, size);
        }
    }
    return false;
}

static bool parse(const IMAGE* image, PE* pe)
{
    const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)image->data;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        !in_bounds(image, (DWORD)dos->e_lfanew, sizeof(IMAGE_NT_HEADERS64)))
    {
        return false;
    }
    pe->image = image;
    pe->nt = (const IMAGE_NT_HEADERS64*)(image->data + dos->e_lfanew);
    pe->sections = IMAGE_FIRST_SECTION(pe->nt);
    pe->text = NULL;
    const IMAGE_FILE_HEADER* header = &pe->nt->FileHeader;
    if (pe->nt->Signature != IMAGE_NT_SIGNATURE || header->Machine != IMAGE_FILE_MACHINE_AMD64 ||
        header->SizeOfOptionalHeader != sizeof(IMAGE_OPTIONAL_HEADER64) ||
        pe->nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXCEPTION ||
        !in_bounds(image, (const BYTE*)pe->sections - image->data, (uint64_t)header->NumberOfSections * sizeof(IMAGE_SECTION_HEADER)))
    {
        return false;
    }
    for (WORD i = 0; i < header->NumberOfSections && pe->text == NULL; i++)
    {
        if (memcmp(pe->sections[i].Name, ".text\0\0\0", IMAGE_SIZEOF_SHORT_NAME) == 0)
        {
            pe->text = &pe->sections[i];
        }
    }
    const IMAGE_DATA_DIRECTORY* pdata = &pe->nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    DWORD offset = 0;
    if (pe->text == NULL || pe->text->Misc.VirtualSize > pe->text->SizeOfRawData ||
        !in_bounds(image, pe->text->PointerToRawData, pe->text->SizeOfRawData) ||
        !rva_offset(pe, pdata->VirtualAddress, pdata->Size, &offset))
    {
        return false;
    }
    pe->functions = (const IMAGE_RUNTIME_FUNCTION_ENTRY*)(image->data + offset);
    pe->function_count = pdata->Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
    return true;
}

static bool function_calls(const PE* pe, DWORD rva, DWORD callee)
{
    const IMAGE_RUNTIME_FUNCTION_ENTRY* entry = NULL;
    for (DWORD low = 0, high = pe->function_count; low < high && entry == NULL;)
    {
        DWORD middle = low + (high - low) / 2;
        if (rva < pe->functions[middle].BeginAddress)
        {
            high = middle;
        }
        else if (rva >= pe->functions[middle].EndAddress)
        {
            low = middle + 1;
        }
        else
        {
            entry = &pe->functions[middle];
        }
    }
    for (int depth = 0; entry != NULL; depth++)
    {
        DWORD info = 0;
        DWORD chained = 0;
        if (!rva_offset(pe, entry->UnwindData, 4, &info))
        {
            return false;
        }
        const BYTE* unwind = pe->image->data + info;
        if (!((unwind[0] >> 3) & UNW_FLAG_CHAININFO))
        {
            break;
        }
        DWORD codes = (unwind[2] + 1u) & ~1u;
        if (depth == MAX_CHAIN_DEPTH ||
            !rva_offset(pe, entry->UnwindData + 4 + codes * sizeof(USHORT), sizeof(*entry), &chained))
        {
            return false;
        }
        entry = (const IMAGE_RUNTIME_FUNCTION_ENTRY*)(pe->image->data + chained);
    }
    DWORD offset = 0;
    if (entry == NULL || entry->EndAddress <= entry->BeginAddress ||
        !rva_offset(pe, entry->BeginAddress, entry->EndAddress - entry->BeginAddress, &offset))
    {
        return false;
    }
    const BYTE* code = pe->image->data + offset;
    for (DWORD i = 0; i + 5 <= entry->EndAddress - entry->BeginAddress; i++)
    {
        if (code[i] == 0xE8 && (int64_t)entry->BeginAddress + i + 5 + read_i32(code + i + 1) == callee)
        {
            return true;
        }
    }
    return false;
}

static const wchar_t* find_corner_style(const PE* pe, DWORD* rva)
{
    const BYTE* code = pe->image->data + pe->text->PointerToRawData;
    DWORD size = pe->text->Misc.VirtualSize;
    for (size_t p = 0; p < ARRAY_COUNT(patterns); p++)
    {
        size_t length = strlen(patterns[p].mask);
        DWORD matches = 0;
        DWORD at = 0;
        for (DWORD i = 0; i + length <= size; i++)
        {
            size_t k = 0;
            while (k < length && (patterns[p].mask[k] == '?' || code[i + k] == (BYTE)patterns[p].bytes[k]))
            {
                k++;
            }
            if (k == length && matches++ == 0)
            {
                at = i;
            }
        }
        if (matches > 1)
        {
            return L"has more than one GetRadiusFromCornerStyle";
        }
        if (matches == 1)
        {
            DWORD call = at + patterns[p].call;
            *rva = (DWORD)((int64_t)pe->text->VirtualAddress + call + 5 + read_i32(code + call + 1));
            return NULL;
        }
    }
    return L"has no GetRadiusFromCornerStyle this tool knows (unsupported build)";
}

static const wchar_t* analyze(const IMAGE* image, LAYOUT* layout)
{
    PE pe;
    DWORD corner_style = 0;
    const wchar_t* reason = NULL;
    memset(layout, 0, sizeof(*layout));
    if (!parse(image, &pe))
    {
        return L"is not an x64 image with code and unwind data";
    }
    if ((reason = find_corner_style(&pe, &corner_style)) != NULL)
    {
        return reason;
    }
    const BYTE* code = image->data + pe.text->PointerToRawData;
    DWORD size = pe.text->Misc.VirtualSize;
    for (DWORD i = 0; i + 8 <= size; i++)
    {
        DWORD op = (code[i + 1] & 0xF0) == 0x40 ? i + 2 : i + 1;
        if (code[i] != 0xF3 || op + 7 > size || code[op] != 0x0F || code[op + 1] != 0x10 || (code[op + 2] & 0xC7) != 0x05)
        {
            continue;
        }
        DWORD rva = pe.text->VirtualAddress + op + 3;
        int64_t target = (int64_t)rva + 4 + read_i32(code + op + 3);
        DWORD value_offset = 0;
        if (target < 0 || target > UINT32_MAX || !rva_offset(&pe, (DWORD)target, sizeof(float), &value_offset))
        {
            continue;
        }
        if ((DWORD)target < pe.text->VirtualAddress + size && (DWORD)target + SLOT_SIZE >= pe.text->VirtualAddress + size &&
            function_calls(&pe, rva, corner_style))
        {
            return no_original;
        }
        uint32_t value;
        memcpy(&value, image->data + value_offset, sizeof(value));
        int kind = value == stock_bits[WINDOW] ? WINDOW : value == stock_bits[SMALL] ? SMALL
                                                                                     : -1;
        if (kind < 0 || !function_calls(&pe, rva, corner_style))
        {
            continue;
        }
        if (layout->site_count == MAX_SITES)
        {
            return L"has more corner radius loads than expected";
        }
        layout->sites[layout->site_count].offset = pe.text->PointerToRawData + op + 3;
        layout->sites[layout->site_count].rva = rva;
        layout->sites[layout->site_count++].kind = kind;
    }
    if (layout->site_count == 0)
    {
        return L"has no corner radius loads";
    }
    static const BYTE zero[SLOT_SIZE] = {0};
    DWORD slot = (size + 3) & ~3u;
    DWORD page = pe.nt->OptionalHeader.SectionAlignment;
    if ((uint64_t)slot + SLOT_SIZE > pe.text->SizeOfRawData || page == 0 ||
        (uint64_t)slot + SLOT_SIZE > ((uint64_t)size + page - 1) / page * page ||
        memcmp(code + slot, zero, SLOT_SIZE) != 0)
    {
        return L"has no unused space at the end of .text";
    }
    layout->text_size_offset = (DWORD)((const BYTE*)&pe.text->Misc.VirtualSize - image->data);
    layout->text_rva = pe.text->VirtualAddress;
    layout->slot_offset = pe.text->PointerToRawData + slot;
    layout->slot_rva = pe.text->VirtualAddress + slot;
    return NULL;
}

static bool patch(const IMAGE* original, const LAYOUT* layout, const long radius[2], IMAGE* patched)
{
    for (int kind = WINDOW; kind <= SMALL; kind++)
    {
        bool found = false;
        for (unsigned i = 0; i < layout->site_count; i++)
        {
            found |= layout->sites[i].kind == kind;
        }
        if (radius[kind] >= 0 && !found)
        {
            return fail(0, kind == WINDOW ? L"has no window radius load" : L"has no small radius load", dwm_path);
        }
    }
    if ((patched->data = malloc(original->size)) == NULL)
    {
        return fail(ERROR_NOT_ENOUGH_MEMORY, L"Patching", dwm_path);
    }
    patched->size = original->size;
    memcpy(patched->data, original->data, original->size);
    for (int kind = WINDOW; kind <= SMALL; kind++)
    {
        float value = radius[kind] >= 0 ? (float)radius[kind] : stock_radius[kind];
        memcpy(patched->data + layout->slot_offset + kind * sizeof(float), &value, sizeof(value));
    }
    for (unsigned i = 0; i < layout->site_count; i++)
    {
        if (radius[layout->sites[i].kind] >= 0)
        {
            int32_t disp = (int32_t)((int64_t)layout->slot_rva + layout->sites[i].kind * (int64_t)sizeof(float) -
                                     (layout->sites[i].rva + 4));
            memcpy(patched->data + layout->sites[i].offset, &disp, sizeof(disp));
        }
    }
    DWORD text_size = layout->slot_rva + (DWORD)SLOT_SIZE - layout->text_rva;
    memcpy(patched->data + layout->text_size_offset, &text_size, sizeof(text_size));
    return true;
}

static bool enable_privileges(void)
{
    static const wchar_t* const names[] = {SE_RESTORE_NAME, SE_DEBUG_NAME};
    HANDLE token = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &token))
    {
        return fail(GetLastError(), L"OpenProcessToken", NULL);
    }
    bool ok = true;
    for (size_t i = 0; ok && i < ARRAY_COUNT(names); i++)
    {
        TOKEN_PRIVILEGES privileges = {1, {{{0, 0}, SE_PRIVILEGE_ENABLED}}};
        ok = LookupPrivilegeValueW(NULL, names[i], &privileges.Privileges[0].Luid) &&
             AdjustTokenPrivileges(token, FALSE, &privileges, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS;
        if (!ok)
        {
            fail(0, L"is not held, run dwm_radius.exe as administrator", names[i]);
        }
    }
    CloseHandle(token);
    return ok;
}

static HANDLE open_privileged(const wchar_t* path, DWORD access)
{
    return CreateFileW(path, access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
}

static bool rename_file(const wchar_t* from, const wchar_t* to, bool replace)
{
    union {
        FILE_RENAME_INFO info;
        BYTE bytes[sizeof(FILE_RENAME_INFO) + MAX_PATH * sizeof(wchar_t)];
    } rename = {0};

    rename.info.ReplaceIfExists = replace;
    rename.info.FileNameLength = (DWORD)(wcslen(to) * sizeof(wchar_t));
    wcscpy_s(rename.info.FileName, MAX_PATH, to);
    HANDLE file = open_privileged(from, DELETE | SYNCHRONIZE);
    bool ok = file != INVALID_HANDLE_VALUE && SetFileInformationByHandle(file, FileRenameInfo, &rename, sizeof(rename));
    DWORD error = GetLastError();
    if (file != INVALID_HANDLE_VALUE)
    {
        CloseHandle(file);
    }
    return ok || fail(error, L"Renaming", from);
}

static bool remove_file(const wchar_t* path)
{
    FILE_DISPOSITION_INFO info = {TRUE};
    HANDLE file = open_privileged(path, DELETE);
    bool ok = file != INVALID_HANDLE_VALUE && SetFileInformationByHandle(file, FileDispositionInfo, &info, sizeof(info));
    if (file != INVALID_HANDLE_VALUE)
    {
        CloseHandle(file);
    }
    if (ok || GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES)
    {
        return true;
    }
    if (!MoveFileExW(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT))
    {
        return fail(GetLastError(), L"Deleting", path);
    }
    wprintf(L"%ls is in use and gets deleted on the next restart\n", path);
    return true;
}

static bool remove_backup(void)
{
    return rename_file(backup_path, replaced_path, true) && remove_file(replaced_path);
}

static bool stage(const IMAGE* patched, const wchar_t* original)
{
    PSECURITY_DESCRIPTOR descriptor = NULL;
    SECURITY_INFORMATION parts = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    DWORD error = GetNamedSecurityInfoW(original, SE_FILE_OBJECT, parts, NULL, NULL, NULL, NULL, &descriptor);
    if (error != ERROR_SUCCESS)
    {
        return fail(error, L"Reading the permissions of", original);
    }
    HANDLE file = CreateFileW(staged_path, GENERIC_WRITE | WRITE_DAC | WRITE_OWNER, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    DWORD written = 0;
    bool ok = file != INVALID_HANDLE_VALUE && WriteFile(file, patched->data, patched->size, &written, NULL) &&
              written == patched->size && FlushFileBuffers(file) && SetKernelObjectSecurity(file, parts, descriptor);
    error = GetLastError();
    LocalFree(descriptor);
    if (file != INVALID_HANDLE_VALUE)
    {
        CloseHandle(file);
    }
    if (!ok)
    {
        remove_file(staged_path);
        return fail(error ? error : ERROR_WRITE_FAULT, L"Writing", staged_path);
    }
    return true;
}

static bool swap_in(const wchar_t* incoming, const wchar_t* outgoing, bool replace)
{
    if (!rename_file(dwm_path, outgoing, replace))
    {
        return false;
    }
    if (rename_file(incoming, dwm_path, false))
    {
        return true;
    }
    if (!rename_file(outgoing, dwm_path, false))
    {
        fail(0, L"is the previous uDWM.dll, rename it back to uDWM.dll", outgoing);
    }
    return false;
}

static bool restart_dwm(void)
{
    HANDLE processes[MAXIMUM_WAIT_OBJECTS];
    DWORD count = 0;
    DWORD found = 0;
    PROCESSENTRY32W entry = {.dwSize = sizeof(entry)};
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
    {
        return fail(GetLastError(), L"CreateToolhelp32Snapshot", NULL);
    }
    for (BOOL more = Process32FirstW(snapshot, &entry); more && found < ARRAY_COUNT(processes);
         more = Process32NextW(snapshot, &entry))
    {
        if (_wcsicmp(entry.szExeFile, L"dwm.exe") != 0)
        {
            continue;
        }
        found++;
        HANDLE process = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, entry.th32ProcessID);
        if (process != NULL && TerminateProcess(process, 0))
        {
            processes[count++] = process;
        }
        else if (process != NULL)
        {
            CloseHandle(process);
        }
    }
    CloseHandle(snapshot);
    bool ok = count == found &&
              (count == 0 || WaitForMultipleObjects(count, processes, TRUE, 5000) < WAIT_OBJECT_0 + count);
    for (DWORD i = 0; i < count; i++)
    {
        CloseHandle(processes[i]);
    }
    return ok || fail(0, L"could not restart DWM, sign out to load the new uDWM.dll", NULL);
}

static bool parse_radius(const wchar_t* text, long* radius)
{
    wchar_t* end = NULL;
    unsigned long value = wcstoul(text, &end, 10);
    if (*text < L'0' || *text > L'9' || *end != L'\0' || value > MAX_RADIUS)
    {
        return false;
    }
    *radius = (long)value;
    return true;
}

static void print_radius(const wchar_t* state, float window_radius, float small_radius)
{
    wprintf(L"%ls, window radius %g, small radius %g\n", state, window_radius, small_radius);
}

int wmain(int argc, wchar_t** argv)
{
    long radius[2] = {-1, -1};
    bool restore = false;
    for (int i = 1; i < argc; i++)
    {
        const wchar_t* flag = argv[i];
        if (wcscmp(flag, L"-h") == 0)
        {
            fputws(L"Usage: dwm_radius.exe [-r PX] [-s PX] [-d] [-h]\n\n"
                   L"  -r PX   Window corner radius, 0 to 64 (default 8)\n"
                   L"  -s PX   Menu, tooltip, thin border corner radius, 0 to 64 (default 4), follows -r if not defined\n"
                   L"  -d      Restore original uDWM.dll\n"
                   L"  -h      Show this help message\n",
                   stdout);
            return 0;
        }
        int kind = wcscmp(flag, L"-r") == 0 ? WINDOW : wcscmp(flag, L"-s") == 0 ? SMALL
                                                                                : -1;
        if (wcscmp(flag, L"-d") == 0 && !restore)
        {
            restore = true;
        }
        else if (kind < 0 || radius[kind] >= 0 || ++i == argc || !parse_radius(argv[i], &radius[kind]))
        {
            fail(0, L"is unknown, repeated or doesnt have a whole number from 0 to 64, see -h", flag);
            return 2;
        }
    }
    if (restore && (radius[WINDOW] >= 0 || radius[SMALL] >= 0))
    {
        fail(0, L"-d can't be combined with -r or -s", NULL);
        return 2;
    }
    if (radius[SMALL] < 0)
    {
        radius[SMALL] = radius[WINDOW];
    }
    bool change = restore || radius[SMALL] >= 0;

    wchar_t system[MAX_PATH];
    UINT length = GetSystemDirectoryW(system, ARRAY_COUNT(system));
    if (length == 0 || length >= ARRAY_COUNT(system) - 24)
    {
        fail(length ? ERROR_BUFFER_OVERFLOW : GetLastError(), L"GetSystemDirectoryW", NULL);
        return 1;
    }
    swprintf(dwm_path, MAX_PATH, L"%ls\\uDWM.dll", system);
    swprintf(backup_path, MAX_PATH, L"%ls\\uDWM_dwm_radius.bak", system);
    swprintf(staged_path, MAX_PATH, L"%ls\\uDWM_dwm_radius.new", system);
    swprintf(replaced_path, MAX_PATH, L"%ls\\uDWM_dwm_radius.old", system);

    IMAGE live = {0};
    IMAGE backup = {0};
    IMAGE patched = {0};
    LAYOUT layout = {0};
    bool ok = (!change || enable_privileges()) && load(dwm_path, &live, restore) &&
              load(backup_path, &backup, live.data != NULL);
    bool patched_dwm = ok && backup.data != NULL && (live.data == NULL || (backup.size == live.size && build_stamp(&backup) == build_stamp(&live) && memcmp(backup.data, live.data, live.size) != 0));
    bool stale = ok && backup.data != NULL && !patched_dwm;
    const IMAGE* original = patched_dwm ? &backup : &live;
    const wchar_t* reason = ok ? analyze(original, &layout) : NULL;
    if (reason != NULL && (!restore || live.data == NULL || reason == no_original))
    {
        ok = fail(0, reason, patched_dwm ? backup_path : dwm_path);
    }
    else if (ok && !change)
    {
        if (patched_dwm)
        {
            float slot[2];
            memcpy(slot, live.data + layout.slot_offset, sizeof(slot));
            print_radius(L"Patched", slot[WINDOW], slot[SMALL]);
        }
        else
        {
            print_radius(L"Original", stock_radius[WINDOW], stock_radius[SMALL]);
        }
        if (stale)
        {
            wprintf(L"Outdated backup %ls, -r or -d deletes it\n", backup_path);
        }
    }
    else if (ok && restore && !patched_dwm)
    {
        ok = !stale || remove_backup();
        _putws(L"uDWM.dll is the original");
    }
    else if (ok && restore)
    {
        ok = live.data != NULL ? swap_in(backup_path, replaced_path, true) : rename_file(backup_path, dwm_path, false);
        if (ok)
        {
            _putws(L"Restored the original uDWM.dll");
            bool restarted = restart_dwm();
            ok = remove_file(replaced_path) && restarted;
        }
    }
    else if (ok)
    {
        ok = patch(original, &layout, radius, &patched) && (!stale || remove_backup()) &&
             stage(&patched, patched_dwm ? backup_path : dwm_path);
        if (ok && !swap_in(staged_path, patched_dwm ? replaced_path : backup_path, patched_dwm))
        {
            remove_file(staged_path);
            ok = false;
        }
        if (ok)
        {
            print_radius(L"Applied", radius[WINDOW] >= 0 ? (float)radius[WINDOW] : stock_radius[WINDOW], (float)radius[SMALL]);
            bool restarted = restart_dwm();
            ok = (!patched_dwm || remove_file(replaced_path)) && restarted;
        }
    }
    free(live.data);
    free(backup.data);
    free(patched.data);
    return ok ? 0 : 1;
}
