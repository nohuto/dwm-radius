# dwm-radius

Sets the corner radius DWM draws on W11 windows and menus by patching the radius loads in `uDWM.dll`.

Documentation on how the patch works can be found in '[Corner Radius](https://noverse.dev/docs/win-config/visibility/corner-radius/)'.

## Usage

```powershell
Usage: dwm_radius.exe [-r PX] [-s PX] [-d] [-h]

  -r PX   Window corner radius, 0 to 64 (Windows uses 8)
  -s PX   Menu, tooltip and thin-border corner radius, 0 to 64 (Windows uses 4), follows -r if not given
  -d      Restore the original uDWM.dll
  -h      Show this help message
```

## Build

x64 only

```
cmake -S . -B build -A x64
cmake --build build --config Release
```
