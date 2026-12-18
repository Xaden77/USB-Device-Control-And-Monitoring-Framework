"""Entry point of the windowed executable, usbfw-gui.exe.

No arguments: open the desktop window (double-click the .exe).
With arguments: behave exactly like usbfw.exe, but with no console window.
Autostart and the GUI's "Start monitor" button use this to run the monitor
silently in the background, e.g.  usbfw-gui.exe run
"""

import sys


def main():
    if len(sys.argv) > 1 and sys.argv[1] not in ("--policy", "--db"):
        import main as cli
        cli.main()
    else:
        import gui
        gui.main()


if __name__ == "__main__":
    main()