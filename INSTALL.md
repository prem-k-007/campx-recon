# CampX Phase 1 — API deployment

The analyzer and workflow are uploaded through the GitHub Contents API.
No repository clone, local Git operations, or Android shared-storage
project directory is required.

The workflow retrieves and verifies the preserved original DEX and APK
archives on the GitHub runner.

Trigger the workflow using the GitHub Actions workflow-dispatch API.
Large analysis outputs are stored in the existing Phase 1 GitHub Release.
