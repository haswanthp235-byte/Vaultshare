# VaultShare
Local classroom demonstration. Python 3.11 or 3.12 recommended. Extract the ZIP to a writable folder. On Windows double-click start.bat with Python installed and internet available to install dependencies. Keep the terminal open. Visit http://127.0.0.1:5003 and stop with Ctrl+C.

Manual setup in PowerShell from this folder

    py -3 -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    .\.venv\Scripts\python.exe -m unittest -v
    .\.venv\Scripts\python.exe app.py

On macOS or Linux use python3 -m venv .venv and replace the Windows Python path with .venv/bin/python.

## Demonstration
1. Create an account. Upload sample.txt. Download the file and compare the contents.
2. Choose Share, set a separate password, 1 hour and 1 download. Copy the full link including the fragment. Send the password separately.
3. Open the link in a private window on this computer. Try a wrong password once, then the correct password. A second download should fail. Refresh the dashboard to see activity.
4. Create another link, revoke it and confirm access is denied. Sign in as another account to see a separate vault.
5. Delete the file to remove its shares. Activity entries remain.

## Implementation and limits
Flask, SQLite, HTML, CSS and JavaScript. The app generates app.db and master.key locally. Keep both private and backed up. Losing the key makes files unreadable. Never commit these files. AES-256-GCM protects file contents with a separate wrapped key per file. The server can decrypt files. Names, sizes and activity are plaintext. No password recovery.
Owner routes use a session cookie with 10-minute idle timeout and CSRF headers for changes. Guest access requires a link and password. Five failed link passwords disable a link. Download counts track successful server responses, even if the user cancels saving.
5 MiB per file, 10 MiB per user. Extension and basic content checks only, no malware scanning. Use sample data. The development server listens on loopback only. External sharing requires deployment on a reachable HTTPS host, production WSGI server, separate key management and security review.
