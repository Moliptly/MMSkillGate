"""Compatibility entry point for the synthetic Rules/OCR checks."""
from run_eval import main

if __name__ == "__main__":
    raise SystemExit(main(default_profiles=("rules", "ocr")))
