import customtkinter as ctk
import os
import threading
from tkinter import filedialog, messagebox
import time
from real_time_detector import SecurityEngine

# --- THEME CONFIG ---
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

# Colors
COLOR_BG = "#1a1a1a"
COLOR_SIDEBAR = "#2b2b2b"
COLOR_ACCENT = "#1f6aa5"
COLOR_DANGER = "#c0392b"
COLOR_SUCCESS = "#27ae60"
COLOR_TEXT = "#ecf0f1"
COLOR_CONSOLE_BG = "#111111"
COLOR_CONSOLE_TEXT = "#00ff00"

class XRDProApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("XRD Professional Defense Suite")
        self.geometry("1100x750")
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.engine = SecurityEngine(self.log_message, self.update_progress)
        self.monitoring_active = False
        self.selected_folders = []

        self.setup_ui()

    def setup_ui(self):
        # --- SIDEBAR ---
        self.sidebar = ctk.CTkFrame(self, width=200, corner_radius=0, fg_color=COLOR_SIDEBAR)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_rowconfigure(4, weight=1)

        self.logo = ctk.CTkLabel(self.sidebar, text="XRD PRO", font=("Roboto", 24, "bold"), text_color=COLOR_ACCENT)
        self.logo.grid(row=0, column=0, padx=20, pady=40)

        self.btn_dash = self.create_nav_btn("Dashboard", 1, self.show_dashboard)
        self.btn_scan = self.create_nav_btn("Scan Folders", 2, self.show_scan_config)
        self.btn_quar = self.create_nav_btn("Quarantine", 3, self.show_quarantine)

        # --- MAIN CONTENT AREA ---
        self.content_area = ctk.CTkFrame(self, fg_color=COLOR_BG, corner_radius=0)
        self.content_area.grid(row=0, column=1, sticky="nsew")
        self.content_area.grid_rowconfigure(0, weight=1)
        self.content_area.grid_columnconfigure(0, weight=1)

        # Initialize Frames
        self.frame_dashboard = self.create_dashboard_frame()
        self.frame_scan = self.create_scan_frame()
        self.frame_quarantine = self.create_quarantine_frame()

        self.show_dashboard()

    def create_nav_btn(self, text, row, cmd):
        btn = ctk.CTkButton(self.sidebar, text=text, command=cmd, fg_color="transparent", 
                            hover_color=COLOR_ACCENT, anchor="w", height=40, font=("Roboto", 14))
        btn.grid(row=row, column=0, sticky="ew", padx=10, pady=5)
        return btn

    # --- DASHBOARD FRAME (Refined Layout) ---
    def create_dashboard_frame(self):
        frame = ctk.CTkFrame(self.content_area, fg_color="transparent")
        
        # Use Grid for better vertical control
        # Row 0: Top Controls (Status, Button, Stats) - Auto Height
        # Row 1: Bottom Log - Expands to fill rest
        frame.grid_rowconfigure(0, weight=0)
        frame.grid_rowconfigure(1, weight=1)
        frame.grid_columnconfigure(0, weight=1)

        # --- TOP SECTION ---
        self.top_section = ctk.CTkFrame(frame, fg_color="transparent")
        self.top_section.grid(row=0, column=0, sticky="ew", padx=20, pady=10)

        # Status
        self.lbl_status = ctk.CTkLabel(self.top_section, text="SYSTEM STATUS: IDLE", font=("Roboto", 16, "bold"), text_color="gray")
        self.lbl_status.pack(pady=(10, 5), anchor="w", padx=10)

        # Start Button
        self.btn_toggle = ctk.CTkButton(self.top_section, text="START MONITORING", command=self.toggle_monitoring, 
                                      font=("Roboto", 14, "bold"), height=50, fg_color=COLOR_SUCCESS)
        self.btn_toggle.pack(pady=10, fill="x", padx=10)

        # Progress Section (Hidden by default)
        self.progress_frame = ctk.CTkFrame(self.top_section, fg_color="transparent")
        self.progress_bar = ctk.CTkProgressBar(self.progress_frame, orientation="horizontal", height=15)
        self.progress_bar.set(0)
        self.progress_bar.pack(fill="x", pady=(5,0))
        self.lbl_eta = ctk.CTkLabel(self.progress_frame, text="Estimated Time: --:--")
        self.lbl_eta.pack(anchor="e")
        
        # Stats Grid
        stats_grid = ctk.CTkFrame(self.top_section, fg_color="transparent")
        stats_grid.pack(pady=10, fill="x", padx=0)
        
        self.stat_threats = self.create_stat_card(stats_grid, "Threats Blocked", "0", COLOR_DANGER, 0)
        self.stat_safe = self.create_stat_card(stats_grid, "Safe Files", "0", COLOR_SUCCESS, 1)
        self.stat_scanned = self.create_stat_card(stats_grid, "Total Scanned", "0", COLOR_ACCENT, 2)
        
        self.count_threats = 0
        self.count_safe = 0
        self.count_scanned = 0

        # --- BOTTOM SECTION (LOGS) ---
        self.bottom_section = ctk.CTkFrame(frame, fg_color=COLOR_SIDEBAR, corner_radius=10)
        self.bottom_section.grid(row=1, column=0, sticky="nsew", padx=20, pady=(0, 20))
        
        self.bottom_section.grid_rowconfigure(1, weight=1)
        self.bottom_section.grid_columnconfigure(0, weight=1)

        # Log Header
        log_header = ctk.CTkFrame(self.bottom_section, fg_color="transparent", height=40)
        log_header.grid(row=0, column=0, sticky="ew", padx=15, pady=5)
        
        ctk.CTkLabel(log_header, text="Live Activity Log", font=("Roboto", 14, "bold")).pack(side="left")
        
        # Download Button
        self.btn_download = ctk.CTkButton(log_header, text="⬇ Download Log", width=120, height=28, 
                                          font=("Roboto", 14), command=self.download_log, fg_color=COLOR_ACCENT)
        self.btn_download.pack(side="right")

        # Console Textbox
        self.console = ctk.CTkTextbox(self.bottom_section, font=("Consolas", 16), fg_color=COLOR_CONSOLE_BG, text_color=COLOR_CONSOLE_TEXT)
        self.console.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 10))
        
        return frame

    def create_stat_card(self, parent, title, value, color, col):
        card = ctk.CTkFrame(parent, fg_color=COLOR_SIDEBAR)
        card.grid(row=0, column=col, sticky="ew", padx=10)
        parent.grid_columnconfigure(col, weight=1)
        
        ctk.CTkLabel(card, text=title, font=("Roboto", 12)).pack(pady=(15, 0))
        lbl = ctk.CTkLabel(card, text=value, font=("Roboto", 28, "bold"), text_color=color)
        lbl.pack(pady=(0, 15))
        return lbl

    # --- SCAN CONFIG FRAME ---
    def create_scan_frame(self):
        frame = ctk.CTkFrame(self.content_area, fg_color="transparent")
        ctk.CTkLabel(frame, text="Monitored Folders", font=("Roboto", 20, "bold")).pack(pady=20, anchor="w", padx=30)

        self.list_folders = ctk.CTkTextbox(frame, height=200)
        self.list_folders.pack(fill="x", padx=30, pady=10)
        self.list_folders.insert("0.0", "No folders selected. Add folders to monitor.")
        self.list_folders.configure(state="disabled")

        btn_box = ctk.CTkFrame(frame, fg_color="transparent")
        btn_box.pack(pady=10, padx=30, fill="x")
        
        ctk.CTkButton(btn_box, text="+ Add Folder", command=self.add_folder, width=150).pack(side="left", padx=5)
        ctk.CTkButton(btn_box, text="Clear List", command=self.clear_folders, fg_color=COLOR_DANGER, width=150).pack(side="left", padx=5)

        return frame

    # --- QUARANTINE FRAME ---
    def create_quarantine_frame(self):
        frame = ctk.CTkFrame(self.content_area, fg_color="transparent")
        ctk.CTkLabel(frame, text="Quarantined Threats", font=("Roboto", 20, "bold"), text_color=COLOR_DANGER).pack(pady=20, anchor="w", padx=30)

        self.list_quarantine = ctk.CTkTextbox(frame, font=("Consolas", 12))
        self.list_quarantine.pack(fill="both", expand=True, padx=30, pady=10)

        btn_refresh = ctk.CTkButton(frame, text="Refresh List", command=self.refresh_quarantine)
        btn_refresh.pack(pady=10)
        
        btn_del = ctk.CTkButton(frame, text="Delete All Permanently", fg_color=COLOR_DANGER, command=self.delete_all_quarantine)
        btn_del.pack(pady=10)
        
        return frame

    # --- LOGIC ---
    def show_dashboard(self): self.show_frame(self.frame_dashboard)
    def show_scan_config(self): self.show_frame(self.frame_scan)
    def show_quarantine(self): 
        self.refresh_quarantine()
        self.show_frame(self.frame_quarantine)

    def show_frame(self, frame):
        self.frame_dashboard.pack_forget()
        self.frame_scan.pack_forget()
        self.frame_quarantine.pack_forget()
        frame.pack(fill="both", expand=True)

    def add_folder(self):
        folder = filedialog.askdirectory()
        if folder:
            if folder not in self.selected_folders:
                self.selected_folders.append(folder)
                self.update_folder_list()
    
    def clear_folders(self):
        self.selected_folders = []
        self.update_folder_list()

    def update_folder_list(self):
        self.list_folders.configure(state="normal")
        self.list_folders.delete("0.0", "end")
        for f in self.selected_folders:
            self.list_folders.insert("end", f"📂 {f}\n")
        self.list_folders.configure(state="disabled")

    def toggle_monitoring(self):
        if not self.monitoring_active:
            # START
            if not self.selected_folders:
                messagebox.showwarning("No Folders", "Please add folders to monitor in the 'Scan Folders' tab.")
                self.show_scan_config()
                return

            self.monitoring_active = True
            self.btn_toggle.configure(text="STOP MONITORING", fg_color=COLOR_DANGER)
            self.lbl_status.configure(text="SYSTEM STATUS: ACTIVE & SCANNING", text_color=COLOR_SUCCESS)
            
            # Show progress bar below the button
            self.progress_frame.pack(pady=10, fill="x", padx=10, after=self.btn_toggle)
            
            self.engine.start_monitoring(self.selected_folders)
            self.log_message("Monitoring Started.", "success")
        else:
            # STOP
            self.monitoring_active = False
            self.engine.stop_monitoring()
            self.btn_toggle.configure(text="START MONITORING", fg_color=COLOR_SUCCESS)
            self.lbl_status.configure(text="SYSTEM STATUS: IDLE", text_color="gray")
            self.progress_frame.pack_forget()
            self.log_message("Monitoring Stopped.", "info")

    def update_progress(self, percent, eta):
        self.progress_bar.set(percent / 100)
        self.lbl_eta.configure(text=f"Estimated Time Remaining: {eta}")
        if percent >= 100:
            self.lbl_eta.configure(text="Scan Complete.")

    def log_message(self, msg, level):
        self.after(0, lambda: self._gui_log(msg, level))

    def _gui_log(self, msg, level):
        timestamp = time.strftime("%H:%M:%S")
        
        if level == "danger":
            self.count_threats += 1
            self.stat_threats.configure(text=str(self.count_threats))
        elif level == "success":
            self.count_safe += 1
            self.stat_safe.configure(text=str(self.count_safe))
        
        self.count_scanned += 1
        self.stat_scanned.configure(text=str(self.count_scanned))

        tag = f"[{level.upper()}]"
        self.console.configure(state="normal")
        self.console.insert("end", f"{timestamp} {tag} {msg}\n")
        self.console.see("end")
        self.console.configure(state="disabled")

    def download_log(self):
        log_content = self.console.get("0.0", "end")
        if not log_content.strip():
            messagebox.showinfo("Info", "Log is empty.")
            return
            
        timestamp = time.strftime("%Y%m%d_%H%M%S")
        default_filename = f"XRD_Log_{timestamp}.txt"
        
        file_path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            initialfile=default_filename,
            filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")]
        )
        
        if file_path:
            try:
                with open(file_path, "w", encoding="utf-8") as f:
                    f.write(log_content)
                messagebox.showinfo("Success", f"Log saved to {file_path}")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to save log: {e}")

    def refresh_quarantine(self):
        files = self.engine.get_quarantine_files()
        self.list_quarantine.configure(state="normal")
        self.list_quarantine.delete("0.0", "end")
        if not files:
            self.list_quarantine.insert("end", "No quarantined files.")
        else:
            for f in files:
                self.list_quarantine.insert("end", f"☣ {f}\n")
        self.list_quarantine.configure(state="disabled")

    def delete_all_quarantine(self):
        if messagebox.askyesno("Confirm", "Are you sure you want to permanently delete these files?"):
            files = self.engine.get_quarantine_files()
            for f in files:
                self.engine.delete_quarantined(f)
            self.refresh_quarantine()
            messagebox.showinfo("Success", "Quarantine cleared.")

if __name__ == "__main__":
    app = XRDProApp()
    app.mainloop()