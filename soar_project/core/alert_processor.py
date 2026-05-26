import logging
from .classification import classify_alert
from playbooks.ransomware_playbook import RansomwarePlaybook
from playbooks.unauthorized_access_playbook import UnauthorizedAccessPlaybook
from core.incident_manager import IncidentManager

class AlertProcessor:
    """
    Clase central que orquesta el procesamiento de una alerta.
    Decide qué hacer con una alerta basándose en su clasificación.
    """
    def __init__(self):
        """
        Inicializa el procesador de alertas, cargando los playbooks disponibles.
        """
        self.incident_manager = IncidentManager()
        # Mapeo de tipos de alerta a las clases de playbook correspondientes.
        self.playbooks = {
            "ANOMALOUS_TRAFFIC": RansomwarePlaybook(self.incident_manager),
            "DATA_EXFILTRATION": RansomwarePlaybook(self.incident_manager), # Reutiliza el playbook de ransomware para aislar el host.
            "UNAUTHORIZED_ACCESS": UnauthorizedAccessPlaybook(self.incident_manager)
        }
        logging.info("AlertProcessor inicializado con los playbooks.")

    def process_alert(self, alert):
        """
        Procesa una única alerta: la clasifica y ejecuta el playbook correspondiente.

        Args:
            alert (dict): El diccionario de la alerta ingerida desde el SIEM.
        """
        try:
            # 1. Clasificar la alerta para determinar su severidad.
            severity = classify_alert(alert)
            logging.info(f"Alerta {alert.get('alert_id')} clasificada con severidad: {severity}")

            # Registrar el inicio del incidente.
            self.incident_manager.start_incident(alert, severity)

            # 2. Seleccionar y ejecutar el playbook basado en el tipo de alerta.
            alert_type = alert.get("type")
            playbook = self.playbooks.get(alert_type)

            if playbook:
                logging.info(f"Invocando playbook para el tipo de alerta: {alert_type}")
                # Pasa la alerta completa al playbook para que tenga todo el contexto.
                playbook.run(alert)
            else:
                logging.warning(f"No se encontró un playbook definido para el tipo de alerta: {alert_type}")
                self.incident_manager.add_log("WARN", f"No se encontró un playbook para el tipo de alerta '{alert_type}'. No se tomaron acciones automáticas.")

            # 3. Finalizar y registrar el reporte del incidente.
            self.incident_manager.end_incident()

        except Exception as e:
            logging.error(f"Error crítico al procesar la alerta {alert.get('alert_id')}: {e}")
            if self.incident_manager.is_active():
                self.incident_manager.add_log("ERROR", f"Fallo en el procesamiento del playbook: {e}")
                self.incident_manager.end_incident()
