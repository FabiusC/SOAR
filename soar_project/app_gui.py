import os
import json
import time
import logging
import threading
import tkinter as tk
from tkinter import ttk, messagebox
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from datetime import datetime
import sys
import psutil

# Asegurar que se importan los módulos locales correctamente
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.append(BASE_DIR)

from core.alert_processor import AlertProcessor
from core.config import SIEM_ALERTS_FILE, LOG_FILE

# --- Manejador de Logs hacia la Interfaz Gráfica ---
class GUIHandler(logging.Handler):
    """
    Toma los logs (INFO, WARNING, ERROR) generados por el backend (AlertProcessor, 
    Playbooks) y los inserta de forma segura mediante eventos a la interfaz gráfica.
    """
    def __init__(self, log_widget, status_var):
        super().__init__()
        self.log_widget = log_widget
        self.status_var = status_var
        
        # Configurar colores semánticos (tags) para la consola
        self.log_widget.tag_config("INFO", foreground="#2ecc71")       # Verde
        self.log_widget.tag_config("BAJO", foreground="#7f8c8d")       # Gris
        self.log_widget.tag_config("WARN", foreground="#f39c12")       # Naranja
        self.log_widget.tag_config("ERROR", foreground="#e74c3c")      # Rojo
        self.log_widget.tag_config("HIGH", foreground="#c0392b", background="#ffffff") # Rojo fuerte resabaltado
        self.log_widget.tag_config("ACTION", foreground="#3498db")     # Azul

    def emit(self, record):
        msg = self.format(record)
        def append_log(m=msg):
            # Determinar el color según el contenido
            tag = "INFO"
            if "[ALTO RIESGO]" in m or record.levelno >= logging.ERROR:
                tag = "HIGH" if "[ALTO RIESGO]" in m else "ERROR"
            elif "[MEDIO RIESGO]" in m or record.levelno == logging.WARNING:
                tag = "WARN"
            elif "[BAJO RIESGO]" in m:
                tag = "BAJO"
            elif "SIMULACIÓN:" in m or "ACTION :" in m:
                tag = "ACTION"
            
            # Comprobar si el scrollbar está al final (tolerancia de 0.01)
            at_bottom = self.log_widget.yview()[1] >= 0.99
            
            self.log_widget.config(state="normal")
            self.log_widget.insert(tk.END, m + "\n", tag)
            
            # Hacer auto-scroll solo si ya estábamos viendo la parte final
            if at_bottom:
                self.log_widget.see(tk.END)
                
            self.log_widget.config(state="disabled")
            
            # Cambiar Panel de Estado si se inicia un playbook
            if "Invocando playbook" in m or "Ejecutando playbook" in m or "Clasificación:" in m:
                self.status_var.set("EJECUTANDO: " + m.split(" - ")[-1])
            # Cambiar estado si finaliza la orquestación
            elif "Fin de la gestión del incidente" in m or "Fin de la gestión" in m:
                self.status_var.set("ESTADO: Orquestador en espera (Monitoreando SIEM)...")

        self.log_widget.after(0, append_log)

# --- Subproceso de Captura de Red Segura (Usa Conexiones Host) ---
class NetworkSniffer(threading.Thread):
    """
    Monitor de red en segundo plano. Escanea las conexiones vivas del host
    (usando psutil) imitando un Live Network Capture, determinando el riesgo.
    """
    def __init__(self):
        super().__init__(daemon=True)
        self.known_conns = set()

    def run(self):
        while True:
            try:
                # Captura conexiones TCP/UDP activas de forma segura
                conns = psutil.net_connections(kind='inet')
                for c in conns:
                    if c.status == 'ESTABLISHED' and c.raddr:
                        # Crear una firma única conexión Origen -> Destino
                        conn_id = f"{c.laddr.ip}:{c.laddr.port} -> {c.raddr.ip}:{c.raddr.port}"
                        
                        if conn_id not in self.known_conns:
                            self.known_conns.add(conn_id)
                            
                            # Criterio heurístico de nivel de riesgo
                            port = c.raddr.port
                            if port in [80, 443, 53]:
                                logging.info(f"[BAJO RIESGO] Tráfico web detectado: {conn_id}")
                            elif port in [22, 3389, 21, 23, 445]:
                                logging.warning(f"[MEDIO RIESGO] Conexión detectada a puerto de gestión/sensible: {conn_id}")
                            elif port > 8000 and port != 8080:
                                logging.info(f"[BAJO RIESGO] Tráfico de aplicación/P2P: {conn_id}")
                            else:
                                logging.info(f"[BAJO RIESGO] Conexión estándar establecida: {conn_id}")

                            # Evitar que el set consuma demasiada RAM
                            if len(self.known_conns) > 50:
                                self.known_conns.clear()
            except Exception:
                pass
            
            # Polling rate (capturará en iteraciones cada N segundos)
            time.sleep(2)


# --- Observador del JSON (SIEM) ---
class SiemAlertHandler(FileSystemEventHandler):
    """Monitorea el archivo siem_alerts.json y dispara el procesamiento visual y de backend."""
    def __init__(self, processor, gui_app):
        self.processor = processor
        self.gui_app = gui_app
        self.last_read_position = 0
        self._read_new_alerts()

    def _read_new_alerts(self):
        try:
            with open(SIEM_ALERTS_FILE, 'r') as f:
                f.seek(self.last_read_position)
                new_content = f.read()
                self.last_read_position = f.tell()

            if not new_content.strip(): return

            for line in new_content.strip().split('\n'):
                if line.strip() and not line.strip().startswith('#'):
                    try:
                        alert = json.loads(line)
                        logging.info(f"📥 [SIEM] Nueva alerta capturada: {alert.get('alert_id', 'N/A')} - ({alert.get('type')})")
                        
                        # 1. Mostrar la alerta visualmente en la Tabla GUI
                        self.gui_app.add_alert_to_table(alert)
                        
                        # 2. Enviar la alerta al backend para procesamiento (Playbooks)
                        self.processor.process_alert(alert)
                        
                    except json.JSONDecodeError:
                        logging.error(f"Error decodificando SIEM Alert en línea: {line}")

        except FileNotFoundError:
            pass

    def on_modified(self, event):
        if not event.is_directory and event.src_path == SIEM_ALERTS_FILE:
            self.gui_app.after(100, self._read_new_alerts)


# --- Aplicación Principal (Custom GUI con Tkinter) ---
class SOARApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("SOAR Local: Panel de Mitigación Automatizada")
        self.geometry("1100x750")
        self.configure(bg="#2c3e50") # Fondo moderno Oscuro
        self.protocol("WM_DELETE_WINDOW", self.on_closing)

        # Variables de UI
        self.status_var = tk.StringVar(value="ESTADO: Orquestador Inicializando...")
        
        # Limpiar logs y alertas anteriores para un inicio limpio
        if os.path.exists(SIEM_ALERTS_FILE): open(SIEM_ALERTS_FILE, 'w').close()
        if os.path.exists(LOG_FILE): open(LOG_FILE, 'w').close()
        
        # Setup Visual
        self.setup_ui()
        
        # Inicializar el procesador Backend
        self.processor = AlertProcessor()
        
        # Conectar el sistema de logging al Panel Visual Log
        gui_handler = GUIHandler(self.log_text, self.status_var)
        gui_handler.setFormatter(logging.Formatter('%(asctime)s [%(levelname)s] - %(message)s'))
        logging.getLogger().handlers = [] # Limpiar handlers anteriores
        logging.getLogger().addHandler(gui_handler)
        logging.getLogger().setLevel(logging.INFO)

        # Iniciar Watchdog (Lector de Alertas SIEM)
        self.start_watchdog()
        self.status_var.set("ESTADO: Orquestador en espera (Monitoreando SIEM y Red)...")
        
        # Iniciar el Monitor de Red / Live Network Capture
        self.network_sniffer = NetworkSniffer()
        self.network_sniffer.start()

    def setup_ui(self):
        # Configurar Estilos de Tablas
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", rowheight=25, font=("Arial", 10), background="#ecf0f1", foreground="black")
        style.configure("Treeview.Heading", font=("Arial", 11, "bold"), background="#34495e", foreground="white")
        style.map('Treeview', background=[('selected', '#3498db')])

        # HEADER TITLE
        title_lbl = tk.Label(self, text="🛡️ PLATAFORMA SOAR: Respuesta y Orquestación Ciberseguridad", font=("Arial", 18, "bold"), fg="white", bg="#2c3e50")
        title_lbl.pack(pady=15)

        # ORCHESTRATION STATUS FRAME
        status_frame = tk.Frame(self, bg="#e67e22")
        status_frame.pack(fill="x", padx=20)
        status_lbl = tk.Label(status_frame, textvariable=self.status_var, font=("Consolas", 14, "bold"), fg="white", bg="#e67e22", pady=8)
        status_lbl.pack()

        # INCOMING ALERTS TABLE PANEL
        lbl_table = tk.Label(self, text="🔔 Alertas Entrantes (SIEM Local)", font=("Arial", 14, "bold"), fg="#bdc3c7", bg="#2c3e50")
        lbl_table.pack(anchor="w", padx=20, pady=(15, 5))

        cols = ("ID", "Timestamp", "Severidad / Tipo", "Origen", "Usuario / Destino")
        self.tree = ttk.Treeview(self, columns=cols, show="headings", height=6)
        for c in cols:
            self.tree.heading(c, text=c)
        self.tree.column("ID", width=120, anchor=tk.CENTER)
        self.tree.column("Timestamp", width=180, anchor=tk.CENTER)
        self.tree.column("Severidad / Tipo", width=220, anchor=tk.W)
        self.tree.column("Origen", width=120, anchor=tk.CENTER)
        self.tree.column("Usuario / Destino", width=180, anchor=tk.CENTER)
        self.tree.pack(fill="x", padx=20)

        # MITIGATION LOGS PANEL
        lbl_logs = tk.Label(self, text="⚙️ Log de Ejecución: Mitigaciones y Estado Playbooks", font=("Arial", 14, "bold"), fg="#bdc3c7", bg="#2c3e50")
        lbl_logs.pack(anchor="w", padx=20, pady=(20, 5))

        # Caja de Texto con Scrollbar estilo consola Hack
        log_frame = tk.Frame(self, bg="#0d1117")
        log_frame.pack(fill="both", expand=True, padx=20)
        
        self.scrollbar = tk.Scrollbar(log_frame)
        self.scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        self.log_text = tk.Text(log_frame, state="disabled", bg="#0d1117", fg="#2ecc71", font=("Consolas", 11), height=14, yscrollcommand=self.scrollbar.set)
        self.log_text.pack(side=tk.LEFT, fill="both", expand=True)
        self.scrollbar.config(command=self.log_text.yview)

        # CONTROL BUTTONS PANEL
        btn_frame = tk.Frame(self, bg="#2c3e50")
        btn_frame.pack(fill="x", pady=20, padx=20)

        # Botón Prueba Hacking Ético
        btn_sim_attack = tk.Button(btn_frame, text="⚠️ Simular Alerta Crítica\n(Hacking Ético - Exfiltración)", bg="#c0392b", fg="white", font=("Arial", 11, "bold"), command=self.simulate_alert, cursor="hand2", padx=15, pady=8)
        btn_sim_attack.pack(side=tk.LEFT)

        # Botón Exportar Reporte .txt
        btn_export = tk.Button(btn_frame, text="📄 Exportar Reporte Completo\n(.TXT Incidencias)", bg="#2980b9", fg="white", font=("Arial", 11, "bold"), command=self.export_report, cursor="hand2", padx=15, pady=8)
        btn_export.pack(side=tk.RIGHT)

    def start_watchdog(self):
        """Inicia el demonio lector del log de SIEM en segundo plano"""
        siem_alerts_dir = os.path.dirname(SIEM_ALERTS_FILE)
        if not os.path.exists(siem_alerts_dir): os.makedirs(siem_alerts_dir)
        if not os.path.exists(SIEM_ALERTS_FILE): open(SIEM_ALERTS_FILE, 'a').close()

        self.observer = Observer()
        event_handler = SiemAlertHandler(self.processor, self)
        self.observer.schedule(event_handler, path=siem_alerts_dir, recursive=False)
        self.observer.start()

    def add_alert_to_table(self, alert):
        """Inserta la nueva alerta en la tabla y colorea el índice de riesgo"""
        # Determinar Severidad para el índice visual
        tipo = alert.get("type", "")
        hostname = alert.get("hostname", "")
        
        tags = ()
        tipo_str = tipo
        if tipo == "DATA_EXFILTRATION" and "ERP" in hostname.upper():
            tipo_str = f"Riesgo ALTO - {tipo}"
            tags = ("riesgo_alto",) # Etiqueta para colorear rojo
        elif tipo == "ANOMALOUS_TRAFFIC":
            tipo_str = f"Riesgo MEDIO - {tipo}"
            tags = ("riesgo_medio",) # Etiqueta para colorear naranja
            
        destino_o_user = alert.get("username") if alert.get("username") else alert.get("destination_ip", "N/A")

        self.tree.insert("", 0, values=(
            alert.get("alert_id"),
            alert.get("timestamp"),
            tipo_str,
            alert.get("source_ip", "N/A"),
            destino_o_user
        ), tags=tags)
        
        # Colores del Índice de Riesgo
        self.tree.tag_configure("riesgo_alto", background="#ffcccc", foreground="#900000")
        self.tree.tag_configure("riesgo_medio", background="#fdebd0", foreground="#d35400")

    def simulate_alert(self):
        """Inyecta una alerta fabricada de Exfiltración ERP directa al SIEM"""
        alert = {
            "alert_id": f"ETHICAL-HACK-{int(time.time())}",
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "name": "Exfiltración Masiva (Host Server ERP)",
            "type": "DATA_EXFILTRATION",
            "source_ip": "10.0.5.15", # IP interna que aislará el SOAR
            "destination_ip": "199.199.199.199",
            "details": "Simulación Académica: Transferencia no autorizada detectada desde equipo HOST ERP.",
            "hostname": "SRV-ERP-01"
        }
        # Escribe al JSON, lo que disparará el SiemAlertHandler automáticamente
        with open(SIEM_ALERTS_FILE, 'a') as f:
            f.write(json.dumps(alert) + "\n")
            
        messagebox.showinfo("Simulador Integrado", "Se inyectó una alerta de Exfiltración ERP.\nEl orquestador debería detectarla y aplicar mitigaciones en breve.")

    def export_report(self):
        """Genera y abre un reporte TXT consolidado con los logs e incidencias de bloqueo"""
        try:
            reports_dir = os.path.join(BASE_DIR, "reports")
            if not os.path.exists(reports_dir): os.makedirs(reports_dir)

            report_path = os.path.join(reports_dir, f"SOAR_Mitigacion_Reporte_{int(time.time())}.txt")
            
            with open(LOG_FILE, 'r') as f_in, open(report_path, 'w') as f_out:
                f_out.write(f"--- REPORTE OFICIAL SOAR: TIEMPO DE RESPUESTA Y MITIGACIONES ---\n")
                f_out.write(f"Generado Automáticamente: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f_out.write("="*70 + "\n\n")
                f_out.write(f_in.read())
            
            # Apertura del documento basada en SO
            if sys.platform == 'win32':
                os.startfile(report_path)
            else:
                import subprocess
                subprocess.call(['xdg-open', report_path])
                
            messagebox.showinfo("Ticket / Reporte Generado", f"Se exportó el reporte a TXT exitosamente.\nUbicación: \n{report_path}")
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo generar el documento TXT: {e}")

    def on_closing(self):
        """Maneja el cierre limpio de hilos de fondo y la ventana"""
        if hasattr(self, 'observer'):
            self.observer.stop()
            self.observer.join(timeout=1.0)
        self.destroy()

if __name__ == "__main__":
    app = SOARApp()
    app.mainloop()
