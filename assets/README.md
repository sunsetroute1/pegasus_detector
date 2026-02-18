# Assets Directory

This folder contains graphical assets needed for the installer build.

## Required files before running `build_installer.bat`:

| File | Size | Purpose |
|------|------|---------|
| `icon.ico` | Any | App icon (shown in taskbar, exe, shortcuts). Multi-resolution ICO recommended (16x16, 32x32, 48x48, 256x256) |
| `installer_banner.bmp` | 164×314 px | Left-side welcome/finish page image in installer |
| `installer_header.bmp` | 150×57 px | Top header image on installer pages |

## Quick icon generation (no design tool needed):

You can generate a basic icon using Python + Pillow:

```python
pip install Pillow
python assets/generate_assets.py
```

Or use any `.ico` file you already have — rename it to `icon.ico` and place it here.

## Free icon sources:
- https://icon-icons.com
- https://flaticon.com
- https://icons8.com

The installer will still build without these files if you remove the icon/bitmap
references from `installer/pegasus_detector.nsi` (lines with `!define MUI_ICON`,
`!define MUI_WELCOMEFINISHPAGE_BITMAP`, `!define MUI_HEADERIMAGE_BITMAP`).
