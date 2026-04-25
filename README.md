THREATGUARD AI — Safety Companion
This is a prototype web app that helps users quickly assess risky messages and take action. It classifies text into:

Safe
Suspicious
Dangerous
For flagged messages it auto-saves evidence to SQLite, shows safety guidance, and provides action buttons:

Emergency call buttons (India): 112, 1091, 181, 1930, 108 (tap-to-call on mobile)
Official portal link: https://cybercrime.gov.in
Alert emergency contacts (demo/simulated)
Important: This is a demo/prototype for presentations. In a real emergency, call local emergency services.

Quick demo test (recommended)
Open the app.
Paste a message like:
I know where you live and I will kill you
Click Analyze → it should show Dangerous 🚨 and reveal call buttons.
Run locally (Windows)

PowerShell

cd $env:USERPROFILE\Desktop\ai-safety-assistant
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python app.py
Open: http://localhost:5000

Put it on GitHub (browser upload — simplest)
Create a new repo on GitHub (empty repo).
In the repo, click Add file → Upload files.
Upload these files from your folder:
app.py
requirements.txt
Procfile
README.md
Click Commit changes.
Deploy fast (recommended): Render.com (free/cheap)
Put this folder on GitHub (new repo).
Go to Render → New → Web Service → connect your GitHub repo.
Settings:
Build Command: pip install -r requirements.txt
Start Command: gunicorn app:app
Deploy. Render will give you a public URL like:
https://your-service.onrender.com
Connect your custom domain (your “xyz” domain)
In Render → your service → Settings → Custom Domains → add yourdomain.com (and/or www.yourdomain.com).
Render will show you DNS records to add at your domain provider:
Usually CNAME for www → the Render hostname
Sometimes A/ANAME for root domain (@) depending on provider
Wait for DNS propagation (often 10–60 minutes, sometimes longer).
HTTPS is handled automatically by Render.
Note about evidence storage on Render
This app uses SQLite. On many hosted platforms, the filesystem can be ephemeral (data may reset on redeploy). For a demo, this is usually fine. For real users, move evidence storage to a managed DB (Postgres/Firebase) and add per-user access control.

Deploy fast: Railway.app (also good)
Push to GitHub.
Railway → New Project → Deploy from GitHub.
Set the start command to:
gunicorn app:app
Add your custom domain in Railway settings and copy the DNS records.
Notes
The classifier is rule-based (demo). Swap it with a real model later.
Voice input uses the browser Web Speech API (support varies).
Evidence is saved to evidence.sqlite3 in the project folder.