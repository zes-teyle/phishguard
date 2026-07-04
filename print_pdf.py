import subprocess
import os

edge_path = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
html_path = r"C:\Users\marzi\.gemini\antigravity-ide\scratch\url-scanner\report_print.html"
pdf_path = r"C:\Users\marzi\.gemini\antigravity-ide\scratch\url-scanner\PhishGuard_Project_Report.pdf"

# Format arguments
args = [
    edge_path,
    "--headless",
    "--disable-gpu",
    "--no-sandbox",
    f"--print-to-pdf={pdf_path}",
    f"file:///{html_path.replace(os.sep, '/')}"
]

print("Launching process:", " ".join(args))
try:
    result = subprocess.run(args, capture_output=True, text=True, timeout=15.0)
    print("\n--- Execution Finished ---")
    print(f"Exit Code: {result.returncode}")
    print(f"Stdout:\n{result.stdout}")
    print(f"Stderr:\n{result.stderr}")
    
    if os.path.exists(pdf_path):
        print("\nSUCCESS: PDF file exists!")
    else:
        print("\nFAILURE: PDF file was NOT created.")
except Exception as e:
    print(f"\nError running subprocess: {str(e)}")
