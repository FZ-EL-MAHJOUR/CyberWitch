"""CyberWitch — You browse. We protect.

Run:  python main.py            (opens the window)
      python main.py --background  (starts silently in the system tray)
"""
import sys

from cyberwitch.app import main

if __name__ == "__main__":
    sys.exit(main())
