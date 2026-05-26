import os
import json
import time
import logging
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from core.alert_processor import AlertProcessor
from core.config import SIEM_ALERTS_FILE, LOG_FILE

# --- Configuración del Logging ---
# Configura un logger para registrar los eventos del SOAR en un archivo y en la consola.
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler()
    ]
)

class SiemAlertHandler(FileSystemEventHandler):
    """
    Manejador de eventos del sistema de archivos para detectar cambios en el archivo de alertas del SIEM.
    Utiliza la librería 'watchdog' para monitorear modificaciones en tiempo real.
    """
    def __init__(self, processor):
        """
        Inicializa el manejador de alertas.

        Args:
            processor (AlertProcessor): La instancia del procesador de alertas que manejará los nuevos eventos.
        """
        self.processor = processor
        # Guarda la posición de la última lectura para no procesar alertas duplicadas.
        self.last_read_position = 0
        # Lee el contenido inicial para establecer la posición.
        self._read_new_alerts()

    def _read_new_alerts(self):
        """
        Lee las nuevas alertas JSON añadidas al archivo desde la última lectura.
        """
        try:
            with open(SIEM_ALERTS_FILE, 'r') as f:
                # Mueve el cursor a la última posición leída.
                f.seek(self.last_read_position)
                new_content = f.read()
                # Actualiza la posición para la próxima lectura.
                self.last_read_position = f.tell()

            if not new_content.strip():
                return

            # Intenta decodificar cada nuevo objeto JSON. Pueden venir varios a la vez.
            # Se asume que cada alerta es un objeto JSON separado por saltos de línea.
            for line in new_content.strip().split('\n'):
                # Ignorar líneas vacías o que son comentarios
                if line.strip() and not line.strip().startswith('#'):
                    try:
                        alert = json.loads(line)
                        logging.info(f"Nueva alerta ingerida del SIEM: {alert.get('alert_id', 'N/A')}")
                        self.processor.process_alert(alert)
                    except json.JSONDecodeError:
                        logging.error(f"Error al decodificar la línea JSON: {line}")

        except FileNotFoundError:
            logging.error(f"El archivo de alertas del SIEM no se encuentra en: {SIEM_ALERTS_FILE}")
        except Exception as e:
            logging.error(f"Error inesperado al leer el archivo de alertas: {e}")

    def on_modified(self, event):
        """
        Método que se invoca cuando el archivo monitoreado es modificado.

        Args:
            event (FileSystemEvent): El evento de modificación del archivo.
        """
        if not event.is_directory and event.src_path == SIEM_ALERTS_FILE:
            logging.info("Se detectó una modificación en el archivo de alertas del SIEM.")
            self._read_new_alerts()

def main():
    """
    Función principal que inicializa y ejecuta el motor SOAR.
    """
    logging.info("Iniciando el motor SOAR académico...")

    # Crear una instancia del procesador de alertas.
    alert_processor = AlertProcessor()

    # Configurar el observador de watchdog.
    event_handler = SiemAlertHandler(alert_processor)
    observer = Observer()
    
    # Asegurarse de que el directorio a observar existe.
    siem_alerts_dir = os.path.dirname(SIEM_ALERTS_FILE)
    if not os.path.exists(siem_alerts_dir):
        logging.error(f"El directorio de alertas del SIEM '{siem_alerts_dir}' no existe. Creándolo.")
        os.makedirs(siem_alerts_dir)
    
    # Crear el archivo de alertas si no existe.
    if not os.path.exists(SIEM_ALERTS_FILE):
        logging.warning(f"El archivo de alertas '{SIEM_ALERTS_FILE}' no existe. Creándolo.")
        open(SIEM_ALERTS_FILE, 'a').close()

    observer.schedule(event_handler, path=siem_alerts_dir, recursive=False)
    
    logging.info(f"Monitoreando el archivo: {SIEM_ALERTS_FILE}")
    
    observer.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        logging.info("Deteniendo el motor SOAR...")
        observer.stop()
    observer.join()
    logging.info("El motor SOAR se ha detenido.")

if __name__ == "__main__":
    main()
