import tkinter as tk
from tkinter import filedialog, messagebox
import customtkinter as ctk
import os
import time
import json
import threading
from datetime import datetime
import shutil

from src.scanner import scan_files
from src.detector import detect_leaks, clean_payload, generate_file_hash
from src.report_manager import generate_report

try:
    import fitz
    PDF_SUPPORT = True
except ImportError:
    PDF_SUPPORT = False

ctk.set_appearance_mode("Dark")

class DataLeakGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("SentinelForge | Forensic Audit Terminal v1.0 X - Active Remediation")
        
        try:
            self.root.state('zoomed')
        except Exception:
            self.root.geometry("1400x900")

        self.bg_main = "#0D1117"
        self.card_bg = "#161B22"
        self.accent_cyan = "#00F0FF"
        self.critical_red = "#FF3366"
        self.warning_amber = "#FF8A00"
        self.safe_green = "#39FF14"
        self.text_primary = "#E6EDF3"
        self.text_secondary = "#8B949E"

        self.root.configure(fg_color=self.bg_main)
        
        self.root.grid_columnconfigure(0, weight=7)
        self.root.grid_columnconfigure(1, weight=3)
        self.root.grid_rowconfigure(2, weight=1)

        # DASHBOARD METRICS
        self.dashboard = ctk.CTkFrame(self.root, fg_color="transparent")
        self.dashboard.grid(row=0, column=0, columnspan=2, sticky="ew", padx=20, pady=(20, 10))
        self.dashboard.grid_columnconfigure((0, 1, 2, 3), weight=1)

        self.total_files_var = tk.StringVar(value="📄 0")
        self.leaks_found_var = tk.StringVar(value="⚠️ 0")
        self.critical_var = tk.StringVar(value="💀 0")
        self.time_var = tk.StringVar(value="⏱️ 0.0s")

        self.create_stat_card(self.dashboard, "FILES SCANNED", self.total_files_var, 0, self.accent_cyan)
        self.create_stat_card(self.dashboard, "TOTAL ANOMALIES", self.leaks_found_var, 1, self.warning_amber)
        self.create_stat_card(self.dashboard, "CRITICAL THREATS", self.critical_var, 2, self.critical_red)
        self.create_stat_card(self.dashboard, "EXECUTION TIME", self.time_var, 3, self.text_primary)

        # CONTROLS AREA
        self.controls_frame = ctk.CTkFrame(self.root, fg_color=self.card_bg, corner_radius=6, border_width=1, border_color="#30363D")
        self.controls_frame.grid(row=1, column=0, columnspan=2, sticky="ew", padx=20, pady=10)
        
        self.scan_btn = ctk.CTkButton(self.controls_frame, text="🛡️ EXECUTE AUDIT SCAN", font=("Consolas", 12, "bold"),
                                      fg_color="transparent", text_color=self.accent_cyan, border_width=2, border_color=self.accent_cyan,
                                      hover_color="#00444D", corner_radius=6, width=220, height=40, command=self.run_scanner)
        self.scan_btn.pack(side="left", padx=20, pady=15)

        self.sanitize_btn = ctk.CTkButton(self.controls_frame, text="✏️ REDACT & SANITIZE", font=("Consolas", 12, "bold"),
                                      fg_color="transparent", text_color=self.warning_amber, border_width=2, border_color=self.warning_amber,
                                      hover_color="#4D2A00", corner_radius=6, width=220, height=40, state="disabled", command=self.run_sanitization)
        self.sanitize_btn.pack(side="left", padx=(0, 20), pady=15)

        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *args: self.apply_filter())
        self.search_entry = ctk.CTkEntry(self.controls_frame, textvariable=self.search_var, placeholder_text="",
                                         width=250, height=40, font=("Consolas", 12), border_width=2, border_color=self.accent_cyan, fg_color="transparent")
        self.search_entry.pack(side="left", padx=10)

        prog_frame = ctk.CTkFrame(self.controls_frame, fg_color="transparent")
        prog_frame.pack(side="right", padx=20)
        self.progress_bar = ctk.CTkProgressBar(prog_frame, width=200, height=8, progress_color=self.accent_cyan, fg_color="#30363D", mode="indeterminate")
        self.progress_bar.pack(pady=15)
        self.progress_bar.set(0)

        # LIVE TERMINAL
        self.terminal_frame = ctk.CTkFrame(self.root, fg_color=self.card_bg, corner_radius=6, border_width=1, border_color="#30363D")
        self.terminal_frame.grid(row=2, column=0, sticky="nsew", padx=(20, 10), pady=(10, 20))
        
        lbl_term = ctk.CTkLabel(self.terminal_frame, text="LIVE FORENSIC LOG", font=("Consolas", 12, "bold"), text_color=self.accent_cyan)
        lbl_term.pack(anchor="w", padx=15, pady=(15, 0))

        self.result_area = tk.Text(self.terminal_frame, bg=self.card_bg, fg=self.safe_green, font=("Consolas", 11),
                                   bd=0, highlightthickness=0, state="disabled", insertbackground=self.accent_cyan, padx=15, pady=10, spacing1=4)
        self.result_area.pack(fill="both", expand=True, padx=5, pady=5)
        self.result_area.bind("<Button-1>", self.on_click_line)
        self.result_area.bind("<Motion>", self.update_cursor)

        # TARGET INTELLIGENCE
        self.intel_frame = ctk.CTkFrame(self.root, fg_color=self.card_bg, corner_radius=6, border_width=1, border_color="#30363D")
        self.intel_frame.grid(row=2, column=1, sticky="nsew", padx=(10, 20), pady=(10, 20))

        lbl_intel = ctk.CTkLabel(self.intel_frame, text="⚠️ TARGET INTELLIGENCE", font=("Consolas", 12, "bold"), text_color=self.warning_amber)
        lbl_intel.pack(anchor="w", padx=15, pady=(15, 10))
        
        # A subtle top border separator as requested in the design
        separator = ctk.CTkFrame(self.intel_frame, height=2, fg_color=self.warning_amber)
        separator.pack(fill="x", padx=15, pady=(0, 15))

        self.build_intel_row("TARGET FILE:", "intel_file", "#FFFFFF")
        self.build_intel_row("THREAT CLASS:", "intel_threat", self.accent_cyan)
        self.build_intel_row("INTEGRITY HASH:", "intel_hash", self.text_secondary)

        risk_frame = ctk.CTkFrame(self.intel_frame, fg_color="transparent")
        risk_frame.pack(fill="x", padx=15, pady=10)
        ctk.CTkLabel(risk_frame, text="RISK SCORE:", font=("Consolas", 11, "bold"), text_color=self.text_secondary, width=110, anchor="w").pack(side="left")
        self.intel_risk_lbl = ctk.CTkLabel(risk_frame, text="0/100", font=("Consolas", 12, "bold"), text_color=self.text_primary)
        self.intel_risk_lbl.pack(side="left", padx=(0, 10))
        self.intel_risk_bar = ctk.CTkProgressBar(risk_frame, width=150, height=8, progress_color=self.critical_red, fg_color="#30363D")
        self.intel_risk_bar.pack(side="left", fill="x", expand=True)
        self.intel_risk_bar.set(0)

        ctk.CTkLabel(self.intel_frame, text="FORENSIC RATIONALE:", font=("Consolas", 11, "bold"), text_color=self.text_secondary).pack(anchor="w", padx=15, pady=(15, 0))
        self.intel_rationale = tk.Text(self.intel_frame, bg=self.bg_main, fg=self.text_secondary, font=("Consolas", 10), wrap="word", bd=0, height=8, state="disabled", padx=10, pady=10)
        self.intel_rationale.pack(fill="x", padx=15, pady=5)

        self.master_findings = []
        self.line_to_data = {} 
        self.target_directory = ""

        self.setup_tags()
        self.run_boot_sequence()

    def build_intel_row(self, label_text, attr_name, val_color):
        frame = ctk.CTkFrame(self.intel_frame, fg_color="transparent")
        frame.pack(fill="x", padx=15, pady=5)
        ctk.CTkLabel(frame, text=label_text, font=("Consolas", 11, "bold"), text_color=self.text_secondary, width=110, anchor="w").pack(side="left")
        val_lbl = ctk.CTkLabel(frame, text="---", font=("Consolas", 11), text_color=val_color, anchor="w")
        val_lbl.pack(side="left", fill="x", expand=True)
        setattr(self, attr_name, val_lbl)

    def create_stat_card(self, parent, title, var, col, color):
        card = ctk.CTkFrame(parent, fg_color=self.card_bg, corner_radius=6, border_width=1, border_color="#30363D")
        card.grid(row=0, column=col, sticky="nsew", padx=10)
        ctk.CTkLabel(card, text=title, font=("Consolas", 11, "bold"), text_color=self.text_secondary).pack(pady=(15, 0))
        ctk.CTkLabel(card, textvariable=var, font=("Consolas", 28, "bold"), text_color=color).pack(pady=(15, 15))

    def setup_tags(self):
        self.result_area.tag_config("SYS", foreground=self.safe_green, font=("Consolas", 11))
        self.result_area.tag_config("CRITICAL", foreground=self.critical_red, font=("Consolas", 11, "bold"))
        self.result_area.tag_config("HIGH", foreground=self.critical_red, font=("Consolas", 11))
        self.result_area.tag_config("MEDIUM", foreground=self.warning_amber, font=("Consolas", 11))
        self.result_area.tag_config("LOW", foreground=self.text_primary, font=("Consolas", 11))
        self.result_area.tag_config("CLEAN", foreground=self.safe_green, font=("Consolas", 11))
        self.result_area.tag_config("TIME", foreground=self.text_secondary, font=("Consolas", 10))

    def run_boot_sequence(self):
        self.result_area.config(state='normal')
        self.scan_btn.configure(state='disabled')
        boot_text = [
            "INITIALIZING FORENSIC CORE...",
            "BOOTING ENTROPIC PROFILE ENGINE...",
            "LOADING AUTOMATED REMEDIATION PROTOCOLS...",
            "SECURE TERMINAL READY. AWAITING TARGET..."
        ]
        def animate():
            for line in boot_text:
                self.result_area.insert(tk.END, f"[sys] {line}\n", "SYS")
                self.result_area.see(tk.END)
                self.root.update()
                time.sleep(0.2)
            self.result_area.config(state='disabled')
            self.scan_btn.configure(state='normal')
        threading.Thread(target=animate, daemon=True).start()

    def update_cursor(self, event):
        idx = self.result_area.index(f"@{event.x},{event.y}").split('.')[0]
        self.result_area.config(cursor="hand2" if idx in self.line_to_data else "arrow")

    def log_message(self, message, data=None):
        self.result_area.config(state='normal')
        
        tag = "SYS"
        if "[CRITICAL]" in message: tag = "CRITICAL"
        elif "[HIGH]" in message: tag = "HIGH"
        elif "[MEDIUM]" in message: tag = "MEDIUM"
        elif "[LOW]" in message: tag = "LOW"
        elif "[+]" in message: tag = "CLEAN"
        elif "FILE:" in message: tag = "SYS"

        current_line = int(self.result_area.index('end-1c').split('.')[0])
        
        if "[sys]" not in message and "FILE:" not in message:
            ts = datetime.now().strftime("%H:%M:%S")
            self.result_area.insert(tk.END, f"[{ts}] ", "TIME")
            
        self.result_area.insert(tk.END, message + "\n", tag)
        
        if data: self.line_to_data[str(current_line)] = data
        self.result_area.config(state='disabled')
        self.result_area.see(tk.END)

    def on_click_line(self, event):
        line_num = self.result_area.index(f"@{event.x},{event.y}").split('.')[0]
        data = self.line_to_data.get(line_num)
        
        if data:
            self.intel_file.configure(text=data.get('file', 'UNKNOWN'))
            self.intel_threat.configure(text=data['type'])
            self.intel_hash.configure(text=data.get('hash', 'N/A')[:24] + "...")
            
            score = data['score']
            self.intel_risk_lbl.configure(text=f"{score}/100", text_color=self.critical_red if score >= 70 else (self.warning_amber if score >= 40 else self.accent_cyan))
            self.intel_risk_bar.set(score / 100)
            self.intel_risk_bar.configure(progress_color=self.critical_red if score >= 70 else (self.warning_amber if score >= 40 else self.accent_cyan))

            self.intel_rationale.config(state="normal")
            self.intel_rationale.delete("1.0", tk.END)
            self.intel_rationale.insert(tk.END, data['rationale'])
            self.intel_rationale.config(state="disabled")

    def apply_filter(self):
        query = self.search_var.get().lower()
        self.result_area.config(state='normal')
        self.result_area.delete('1.0', tk.END)
        self.line_to_data = {}
        self.result_area.config(state='disabled')
        for entry in self.master_findings:
            matches = [l for l in entry['leaks'] if query in l['type'].lower() or query in l['risk'].lower() or query in entry['file'].lower()]
            if matches:
                self.log_message(f"--- FILE: {entry['file']} ---")
                for leak in matches: 
                    leak_data = leak.copy()
                    leak_data['file'] = entry['file']
                    leak_data['hash'] = entry['hash']
                    self.log_message(f"   -> [{leak['risk']}] ({leak['score']}/100) {leak['type']}: {leak['masked']}", data=leak_data)

    def run_scanner(self):
        self.target_directory = filedialog.askdirectory()
        if not self.target_directory: return
        self.scan_btn.configure(state='disabled')
        self.sanitize_btn.configure(state='disabled')
        self.progress_bar.start()
        threading.Thread(target=self.scan_worker, args=(self.target_directory,), daemon=True).start()

    def run_sanitization(self):
        if not self.master_findings: return
        confirm = messagebox.askyesno("Confirm Sanitization", "This will create a safe copy of text-based files, automatically stripping out compromised data. Proceed?")
        if not confirm: return

        vault_dir = os.path.join(self.target_directory, "sanitized_vault")
        os.makedirs(vault_dir, exist_ok=True)
        sanitized_count = 0

        self.log_message("\n[sys] INITIALIZING AUTOMATED DATA SANITIZATION...")

        for entry in self.master_findings:
            original_path = entry['full_path']
            filename = entry['file']
            ext = os.path.splitext(filename)[1].lower()

            if ext not in ['.txt', '.csv', '.log', '.json']:
                self.log_message(f"[warn] SKIPPING {filename} (Binary formats locked)")
                continue

            try:
                with open(original_path, 'r', encoding='utf-8', errors='ignore') as f: content = f.read()
                for leak in entry['leaks']: content = content.replace(leak['value'], leak['masked'])
                with open(os.path.join(vault_dir, f"CLEAN_{filename}"), 'w', encoding='utf-8') as f: f.write(content)
                sanitized_count += 1
                self.log_message(f"[+] SANITIZED & VAULTED: {filename}")
            except Exception as e:
                self.log_message(f"[ERR] FAILED TO SANITIZE {filename}")

        self.log_message(f"[sys] REMEDIATION COMPLETE. {sanitized_count} FILES SECURED.")
        messagebox.showinfo("Success", f"Successfully sanitized {sanitized_count} files.\nSaved in: {vault_dir}")

    def scan_worker(self, target_dir):
        start_time = time.time()
        files = scan_files(target_dir)
        all_results, total, critical = [], 0, 0
        timeline_events = []
        
        self.result_area.config(state='normal')
        self.result_area.delete('1.0', tk.END)
        self.line_to_data = {}
        self.result_area.config(state='disabled')

        state_file = "reports/forensic_state.json"
        os.makedirs("reports", exist_ok=True)
        previous_state = {}
        if os.path.exists(state_file):
            try:
                with open(state_file, "r") as f: previous_state = json.load(f)
            except Exception: pass

        current_state = {}

        for idx, f_path in enumerate(files):
            content = ""
            fname = os.path.basename(f_path)
            ext = os.path.splitext(f_path)[1].lower()
            
            try:
                mtime_raw = os.path.getmtime(f_path)
                mtime_str = datetime.fromtimestamp(mtime_raw).strftime('%Y-%m-%d %H:%M:%S')
            except Exception: mtime_str = "UNKNOWN"

            try:
                if ext == '.pdf' and PDF_SUPPORT:
                    doc = fitz.open(f_path)
                    for page in doc: content += page.get_text() + " \n "
                    doc.close()
                else:
                    with open(f_path, 'rb') as f: content = clean_payload(f.read(1024*1024))

                if not content.strip():
                    continue

                leaks = detect_leaks(content)
                unique_dict = {}
                for l in leaks:
                    val = l['value']
                    if val not in unique_dict: unique_dict[val] = l
                    elif l['score'] > unique_dict[val]['score']: unique_dict[val] = l
                
                unique_leaks = list(unique_dict.values())
                file_fingerprint = generate_file_hash(f_path)
                
                current_state[f_path] = {"hash": file_fingerprint, "leak_count": len(unique_leaks), "last_modified": mtime_str}
                prev_data = previous_state.get(f_path)

                if unique_leaks:
                    if not prev_data: timeline_events.append({"time": mtime_str, "file": fname, "event": "NEW INFECTION DISCOVERED", "detail": f"{len(unique_leaks)} leaks found."})
                    elif prev_data["hash"] != file_fingerprint:
                        if len(unique_leaks) > prev_data["leak_count"]: timeline_events.append({"time": mtime_str, "file": fname, "event": "PAYLOAD INJECTED", "detail": "File modified and new secrets introduced."})
                        elif len(unique_leaks) < prev_data["leak_count"]: timeline_events.append({"time": mtime_str, "file": fname, "event": "PARTIAL SCRUB", "detail": "File modified. Some data removed."})
                        else: timeline_events.append({"time": mtime_str, "file": fname, "event": "DATA MUTATION", "detail": "File altered but leak count remains stable."})
                    
                    all_results.append({"file": fname, "full_path": f_path, "hash": file_fingerprint, "leaks": unique_leaks, "mtime": mtime_str})
                    self.log_message(f"--- FILE: {fname} ---")
                    
                    for l in unique_leaks:
                        leak_data = l.copy()
                        leak_data['file'] = fname
                        leak_data['hash'] = file_fingerprint
                        self.log_message(f"   -> [{l['risk']}] ({l['score']}/100) {l['type']}: {l['masked']}", data=leak_data)
                        total += 1
                        if l['score'] >= 70: critical += 1
                else: 
                    if prev_data and prev_data["leak_count"] > 0: timeline_events.append({"time": mtime_str, "file": fname, "event": "THREAT NEUTRALIZED", "detail": "File is now clean."})

                self.total_files_var.set(f"📄 {len(files)}")
                self.leaks_found_var.set(f"⚠️ {total}")
                self.critical_var.set(f"💀 {critical}")
                
            except Exception: self.log_message(f"[ERR] I/O FAILURE: {fname}")

        try:
            with open(state_file, "w") as f: json.dump(current_state, f, indent=4)
        except Exception: pass

        self.master_findings = all_results
        self.time_var.set(f"⏱️ {round(time.time() - start_time, 4)}s")
        self.root.after(0, lambda: self.finalize(all_results, total, timeline_events))

    def finalize(self, results, count, timeline_events):
        self.progress_bar.stop()
        self.scan_btn.configure(state='normal')
        
        if results:
            self.sanitize_btn.configure(state='normal')
            
        if results or timeline_events:
            generate_report(results, timeline_events)
            if messagebox.askyesno("Audit Complete", f"Identified {count} anomalies.\nOpen SentinelForge Dashboard?"):
                os.startfile(os.path.abspath("reports/forensic_dashboard.html"))

if __name__ == "__main__":
    app = ctk.CTk()
    gui = DataLeakGUI(app)
    app.mainloop()