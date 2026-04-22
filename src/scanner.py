import os

def scan_files(directory):
    """
    Universal crawler. 
    Scans ALL files regardless of extension to find hidden leaks.
    """
    file_list = []
    # Professional tools always ignore system/cache folders
    exclude = {'.git', '__pycache__', 'venv', 'reports', '.idea', '.vscode'}

    for root, dirs, files in os.walk(directory):
        # This line prevents the scanner from wasting time in system folders
        dirs[:] = [d for d in dirs if d not in exclude]
        
        for file in files:
            file_list.append(os.path.join(root, file))
    
    return file_list