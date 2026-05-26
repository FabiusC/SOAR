import os

# --- Rutas del Proyecto ---
# Obtiene la ruta base del proyecto para construir rutas absolutas.
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Ruta al archivo JSON que simula la salida de alertas del SIEM.
SIEM_ALERTS_FILE = os.path.join(BASE_DIR, 'siem_alerts', 'siem_alerts.json')

# Ruta al archivo JSON que simula la base de datos de usuarios.
USERS_DB_FILE = os.path.join(BASE_DIR, 'database', 'users_db.json')

# Ruta al archivo de log donde se registrarán los incidentes y acciones.
LOG_FILE = os.path.join(BASE_DIR, 'logs', 'incidents.log')

# --- Configuración de APIs Externas ---
# Clave de API para VirusTotal. Reemplazar con una clave real.
# Puedes obtener una gratuita registrándote en https://www.virustotal.com/
VIRUSTOTAL_API_KEY = "TU_API_KEY_DE_VIRUSTOTAL_AQUI"
VIRUSTOTAL_API_URL = "https://www.virustotal.com/api/v3/ip_addresses/"

# --- Umbrales y Configuraciones de Playbooks ---
# Umbral de reportes maliciosos en VirusTotal para considerar una IP como maliciosa.
VT_MALICIOUS_THRESHOLD = 5
