import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import requests
from urllib.parse import urlparse

DEVELOPER = "مقتدى الكعبي"

BG = "#07111f"
CARD = "#0f1b2d"
ACCENT = "#38bdf8"
ACCENT2 = "#22c55e"
TEXT = "#e6edf7"
MUTED = "#8aa0b8"
OUTPUT_BG = "#020817"

HEADERS_INFO = {
    "Strict-Transport-Security": "يفضل تفعيله على HTTPS",
    "Content-Security-Policy": "يساعد في تقليل مخاطر XSS",
    "X-Content-Type-Options": "يفضل nosniff",
    "X-Frame-Options": "يفضل SAMEORIGIN أو DENY",
    "Referrer-Policy": "يفضل تحديد سياسة مناسبة",
    "Permissions-Policy": "يفضل تقييد الميزات غير الضرورية"
}

class WebSecurityInspector:
    def __init__(self, root):
        self.root = root
        self.root.title("🛡️ Web Security Inspector")
        self.root.geometry("980x690")
        self.root.configure(bg=BG)

        self.setup_style()
        self.build_ui()

    def setup_style(self):
        style = ttk.Style()
        style.theme_use("clam")

        style.configure("Main.TFrame", background=BG)
        style.configure("Card.TFrame", background=CARD)

        style.configure("Title.TLabel", background=BG, foreground=TEXT, font=("Segoe UI", 22, "bold"))
        style.configure("Sub.TLabel", background=BG, foreground=MUTED, font=("Segoe UI", 10))
        style.configure("CardLabel.TLabel", background=CARD, foreground=TEXT, font=("Segoe UI", 10, "bold"))

        style.configure("Custom.TEntry", fieldbackground="#13243a", foreground=TEXT, padding=10, borderwidth=0)

        style.configure("Primary.TButton", background=ACCENT, foreground="black", padding=10, font=("Segoe UI", 10, "bold"))
        style.map("Primary.TButton", background=[("active", "#7dd3fc")])

        style.configure("Success.TButton", background=ACCENT2, foreground="black", padding=10, font=("Segoe UI", 10, "bold"))
        style.map("Success.TButton", background=[("active", "#4ade80")])

    def build_ui(self):
        main = ttk.Frame(self.root, style="Main.TFrame")
        main.pack(fill="both", expand=True, padx=20, pady=20)

        topbar = tk.Frame(main, bg="#0a1628", height=70)
        topbar.pack(fill="x")
        topbar.pack_propagate(False)

        tk.Label(topbar, text="🛡️ Web Security Inspector", bg="#0a1628", fg=TEXT,
                 font=("Segoe UI", 22, "bold")).pack(anchor="w", padx=16, pady=(10, 0))
        tk.Label(topbar, text=f"Developed by {DEVELOPER}", bg="#0a1628", fg=MUTED,
                 font=("Segoe UI", 10)).pack(anchor="w", padx=16)

        card = ttk.Frame(main, style="Card.TFrame")
        card.pack(fill="x", pady=(16, 12))

        controls = ttk.Frame(card, style="Card.TFrame")
        controls.pack(fill="x", padx=16, pady=16)

        ttk.Label(controls, text="رابط الموقع", style="CardLabel.TLabel").grid(row=0, column=0, padx=(0, 10), sticky="w")
        self.url_var = tk.StringVar()
        ttk.Entry(controls, textvariable=self.url_var, width=62, style="Custom.TEntry").grid(row=0, column=1, sticky="ew")
        ttk.Button(controls, text="فحص", command=self.check_site, style="Primary.TButton").grid(row=0, column=2, padx=8)
        ttk.Button(controls, text="حفظ", command=self.save_result, style="Success.TButton").grid(row=0, column=3)
        controls.columnconfigure(1, weight=1)

        self.output = tk.Text(main, bg=OUTPUT_BG, fg=TEXT, insertbackground="white",
                              relief="flat", font=("Consolas", 11), wrap="word",
                              padx=14, pady=14)
        self.output.pack(fill="both", expand=True)

        self.status_var = tk.StringVar(value="جاهز")
        tk.Label(main, textvariable=self.status_var, bg="#122033", fg="#c9d7e5",
                 anchor="w", padx=12, pady=9, font=("Segoe UI", 9, "bold")).pack(fill="x", pady=(12, 0))

    def normalize_url(self, url):
        url = url.strip()
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        return url

    def write_output(self, text):
        self.output.delete("1.0", tk.END)
        self.output.insert(tk.END, text)

    def check_site(self):
        url = self.url_var.get().strip()
        if not url:
            messagebox.showwarning("تنبيه", "أدخل رابط الموقع أولاً.")
            return

        self.status_var.set("جاري الفحص...")
        self.root.update_idletasks()

        try:
            url = self.normalize_url(url)
            response = requests.get(url, timeout=12, allow_redirects=True, headers={"User-Agent": "Mozilla/5.0"})
            final_url = response.url
            headers = response.headers
            parsed = urlparse(final_url)

            lines = []
            lines.append("=" * 72)
            lines.append("WEB SECURITY REPORT")
            lines.append("=" * 72)
            lines.append(f"Input URL      : {url}")
            lines.append(f"Final URL      : {final_url}")
            lines.append(f"Domain         : {parsed.netloc}")
            lines.append(f"Status Code    : {response.status_code}")
            lines.append(f"HTTPS Enabled  : {'Yes' if final_url.startswith('https://') else 'No'}")
            lines.append("")
            lines.append("Security Headers")
            lines.append("-" * 72)

            score = 0
            for header, note in HEADERS_INFO.items():
                value = headers.get(header)
                if value:
                    score += 1
                    lines.append(f"[OK] {header}: {value}")
                else:
                    lines.append(f"[MISSING] {header} -> {note}")

            lines.append("")
            lines.append("Additional Info")
            lines.append("-" * 72)
            lines.append(f"Server         : {headers.get('Server', 'Hidden/Not Exposed')}")
            lines.append(f"X-Powered-By   : {headers.get('X-Powered-By', 'Hidden/Not Exposed')}")
            lines.append("")
            lines.append(f"Security Score : {score}/{len(HEADERS_INFO)}")
            lines.append(f"Developed by   : {DEVELOPER}")

            self.write_output("\n".join(lines))
            self.status_var.set("اكتمل الفحص.")
        except Exception as e:
            self.write_output(f"حدث خطأ أثناء الفحص:\n{e}")
            self.status_var.set("فشل الفحص.")

    def save_result(self):
        content = self.output.get("1.0", tk.END).strip()
        if not content:
            messagebox.showwarning("تنبيه", "لا توجد نتيجة لحفظها.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")],
            initialfile="web_security_report.txt"
        )
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            messagebox.showinfo("تم", "تم حفظ التقرير بنجاح.")

if __name__ == "__main__":
    root = tk.Tk()
    app = WebSecurityInspector(root)
    root.mainloop()