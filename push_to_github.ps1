$git = "C:\Program Files\Git\cmd\git.exe"
Set-Location "C:\Users\RATAN RAJ SINGH\OneDrive\Desktop\satark"

& $git config --global user.name "Ratan Raj Singh"
& $git config --global user.email "ratanrajsingh@github.com"
& $git config --global init.defaultBranch main

& $git init
& $git add .
& $git commit -m "Initial commit: Satark MVP for OVERCLOCK 26 (SW-16, Team Zero Gravity)"
& $git branch -M main
& $git remote add origin https://github.com/ratanrajsingh/Satark.git
& $git push -u origin main
