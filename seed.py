"""Kept for older instructions. Use:  python lab.py --reset"""
import sys

import lab

if __name__ == "__main__":
    print("seed.py is now part of the lab controller; running: python lab.py --reset\n")
    sys.exit(lab.main(["--reset"] + sys.argv[1:]))
