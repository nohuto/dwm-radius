#define wmain dwm_radius_main
#include "../src/dwm_radius.c"
#undef wmain

static int failures;

static void check(bool ok, const char* what, const long radius[2])
{
    if (!ok)
    {
        failures++;
        printf("FAIL window %ld, small %ld: %s\n", radius[WINDOW], radius[SMALL], what);
    }
}

static float loaded_radius(const IMAGE* image, DWORD site)
{
    PE pe;
    DWORD offset = 0;
    float value = -1.0f;
    if (parse(image, &pe))
    {
        DWORD next = pe.text->VirtualAddress + (site - pe.text->PointerToRawData) + 4;
        if (rva_offset(&pe, next + (DWORD)read_i32(image->data + site), sizeof(value), &offset))
        {
            memcpy(&value, image->data + offset, sizeof(value));
        }
    }
    return value;
}

static bool expected_change(const LAYOUT* layout, DWORD at)
{
    bool expected = at - layout->text_size_offset < sizeof(DWORD) || at - layout->slot_offset < SLOT_SIZE;
    for (unsigned i = 0; i < layout->site_count; i++)
    {
        expected |= at - layout->sites[i].offset < sizeof(int32_t);
    }
    return expected;
}

static void test_patch(const IMAGE* original, const LAYOUT* layout, const long radius[2])
{
    IMAGE patched = {0};
    LAYOUT unused;
    if (!patch(original, layout, radius, &patched) || patched.size != original->size)
    {
        check(false, "patch failed", radius);
        free(patched.data);
        return;
    }
    for (unsigned i = 0; i < layout->site_count; i++)
    {
        int kind = layout->sites[i].kind;
        float expected = radius[kind] >= 0 ? (float)radius[kind] : stock_radius[kind];
        check(loaded_radius(&patched, layout->sites[i].offset) == expected, "a load reads the wrong radius", radius);
    }
    bool clean = true;
    for (DWORD i = 0; i < original->size; i++)
    {
        clean &= patched.data[i] == original->data[i] || expected_change(layout, i);
    }
    check(clean, "bytes outside the patch changed", radius);
    check(analyze(&patched, &unused) == no_original, "the patched image is not recognized as patched", radius);
    free(patched.data);
}

int wmain(void)
{
    static const long radii[][2] = {{0, 0}, {2, 2}, {16, 3}, {64, 64}, {-1, 5}};
    wchar_t system[MAX_PATH];
    IMAGE original = {0};
    LAYOUT layout;
    if (GetSystemDirectoryW(system, ARRAY_COUNT(system)) == 0)
    {
        return 1;
    }
    swprintf(dwm_path, MAX_PATH, L"%ls\\uDWM.dll", system);
    swprintf(backup_path, MAX_PATH, L"%ls\\uDWM_dwm_radius.bak", system);
    if (!load(dwm_path, &original, false))
    {
        return 1;
    }
    const wchar_t* reason = analyze(&original, &layout);
    if (reason == no_original)
    {
        free(original.data);
        if (!load(backup_path, &original, false))
        {
            return 1;
        }
        reason = analyze(&original, &layout);
    }
    if (reason != NULL)
    {
        fail(0, reason, dwm_path);
        return 1;
    }
    for (size_t i = 0; i < ARRAY_COUNT(radii); i++)
    {
        test_patch(&original, &layout, radii[i]);
    }
    free(original.data);
    printf("%u loads, %d failures\n", layout.site_count, failures);
    return failures != 0;
}
