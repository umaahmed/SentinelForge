import customtkinter as ctk
from src.gui import DataLeakGUI

def run_gui():
    # Initialize the modern SOC window, NOT vanilla tkinter
    ctk.set_appearance_mode("Dark")
    app = ctk.CTk()
    gui = DataLeakGUI(app)
    app.mainloop()

if __name__ == "__main__":
    run_gui()