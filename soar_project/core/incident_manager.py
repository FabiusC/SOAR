import logging
from datetime import datetime

class IncidentManager:
    """
    Gestiona la creación y registro de reportes de incidentes.
    Mantiene un registro cronológico de las acciones tomadas durante un flujo de trabajo.
    """
    def __init__(self):
        self.current_incident = None
        self.timeline = []
        self.active = False

    def start_incident(self, alert, severity):
        """
        Inicia un nuevo registro de incidente.

        Args:
            alert (dict): La alerta que originó el incidente.
            severity (str): La severidad clasificada de la alerta.
        """
        self.current_incident = {
            "incident_id": alert.get("alert_id", "N/A"),
            "start_time": datetime.utcnow().isoformat() + "Z",
            "alert_details": alert,
            "severity": severity,
            "status": "en_progreso"
        }
        self.timeline = []
        self.active = True
        self.add_log("INFO", f"Inicio de gestión de incidente para la alerta {self.current_incident['incident_id']}.")

    def add_log(self, level, message):
        """
        Añade una entrada a la línea de tiempo del incidente.

        Args:
            level (str): El nivel del log (e.g., 'INFO', 'ACTION', 'WARN', 'ERROR').
            message (str): El mensaje a registrar.
        """
        if not self.active:
            logging.warning("Se intentó añadir un log sin un incidente activo.")
            return
            
        log_entry = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "level": level,
            "message": message
        }
        self.timeline.append(log_entry)
        logging.info(f"[Incidente {self.current_incident['incident_id']}] {level}: {message}")

    def end_incident(self):
        """
        Finaliza el incidente y escribe el reporte completo en el archivo de logs.
        """
        if not self.active:
            logging.warning("Se intentó finalizar un incidente que no estaba activo.")
            return

        self.current_incident["end_time"] = datetime.utcnow().isoformat() + "Z"
        self.current_incident["status"] = "cerrado"
        self.current_incident["timeline"] = self.timeline
        
        self.add_log("INFO", "Fin de la gestión del incidente.")
        
        # Escribir el reporte final.
        self._write_report()
        
        # Limpiar estado.
        self.current_incident = None
        self.timeline = []
        self.active = False

    def is_active(self):
        """
        Verifica si hay un incidente activo.

        Returns:
            bool: True si hay un incidente en progreso, False en caso contrario.
        """
        return self.active

    def _write_report(self):
        """
        Escribe el reporte del incidente en un formato estructurado (ej. texto plano).
        """
        try:
            from core.config import LOG_FILE
            with open(LOG_FILE, 'a') as f:
                f.write("="*80 + "\n")
                f.write(f"REPORTE DE INCIDENTE: {self.current_incident['incident_id']}\n")
                f.write("="*80 + "\n")
                f.write(f"Severidad: {self.current_incident['severity']}\n")
                f.write(f"Estado: {self.current_incident['status']}\n")
                f.write(f"Inicio: {self.current_incident['start_time']}\n")
                f.write(f"Fin: {self.current_incident['end_time']}\n\n")
                
                f.write("--- Detalles de la Alerta Original ---\n")
                for key, value in self.current_incident['alert_details'].items():
                    f.write(f"  {key}: {value}\n")
                f.write("\n")

                f.write("--- Línea de Tiempo de Acciones ---\n")
                for entry in self.current_incident['timeline']:
                    f.write(f"[{entry['timestamp']}] [{entry['level']}] {entry['message']}\n")
                
                f.write("="*80 + "\n\n")
            logging.info(f"Reporte del incidente {self.current_incident['incident_id']} guardado en {LOG_FILE}")
        except Exception as e:
            logging.error(f"No se pudo escribir el reporte del incidente: {e}")
