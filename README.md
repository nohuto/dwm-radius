# dwm-radius

Sets the corner radius DWM draws on W11 windows and menus by patching the radius loads in `uDWM.dll`. 

> [!IMPORTANT]
> Requires 22H2+, 21H2 isn't supported

Documentation on how the patch works can be found in '[Corner Radius](https://noverse.dev/docs/win-config/visibility/corner-radius/)'.

## Examples

### 0px

![](https://github.com/nohuto/dwm-radius/blob/main/assets/0px.png?raw=true)

### 2px

![](https://github.com/nohuto/dwm-radius/blob/main/assets/2px.png?raw=true)

### 8px (default)

![](https://github.com/nohuto/dwm-radius/blob/main/assets/8px-default.png?raw=true)

### 16px

![](https://github.com/nohuto/dwm-radius/blob/main/assets/16px.png?raw=true)

### 32px

![](https://github.com/nohuto/dwm-radius/blob/main/assets/32px.png?raw=true)

### 64px (max)

![](https://github.com/nohuto/dwm-radius/blob/main/assets/64px.png?raw=true)

## Usage

```powershell
Usage: dwm_radius.exe [-r PX] [-s PX] [-d] [-h]

  -r PX   Window corner radius, 0 to 64 (default 8)
  -s PX   Menu, tooltip, thin border corner radius, 0 to 64 (default 4), follows -r if not defined
  -d      Restore original uDWM.dll
  -h      Show this help message
```

## Build

x64 only

```
cmake -S . -B build -A x64
cmake --build build --config Release
ctest --test-dir build -C Release
```
