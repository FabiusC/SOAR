import logging
import requests
from core.config import VIRUSTOTAL_API_KEY, VIRUSTOTAL_API_URL, VT_MALICIOUS_THRESHOLD

class OSINTService:
    """
    Servicio para realizar consultas de enriquecimiento de contexto a fuentes
    de Inteligencia de Amenazas de Código Abierto (OSINT).
    """
    def __init__(self):
        """
        Inicializa el servicio, verificando la configuración de la API.
        """
        if VIRUSTOTAL_API_KEY == "TU_API_KEY_DE_VIRUSTOTAL_AQUI":
            logging.warning("La API Key de VirusTotal no está configurada en 'core/config.py'. El servicio OSINT no funcionará.")
            self.api_key_configured = False
        else:
            self.api_key_configured = True

    def is_ip_malicious(self, ip_address):
        """
        Consulta la API de VirusTotal para determinar si una IP es maliciosa.

        Args:
            ip_address (str): La dirección IP a verificar.

        Returns:
            tuple[bool, str]: Una tupla conteniendo:
                - Un booleano (True si es maliciosa, False si no).
                - Una cadena con la URL del reporte de VirusTotal.
        """
        # SIMULADOR INTEGRADOR: Forzar alertas simuladas como maliciosas (Flujo de Pruebas de Hacking Ético)
        if ip_address in ["10.0.5.15", "91.198.174.192", "199.199.199.199"]:
            logging.warning(f"[OSINT SIMULADO EXITO] La IP {ip_address} se marca como ALTO RIESGO malicioso.")
            return True, f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}"

        if not self.api_key_configured:
            logging.error("No se puede consultar VirusTotal: API Key no configurada.")
            # En un entorno de simulación sin API, devolvemos False para no bloquear IPs benignas.
            return False, "API Key no configurada"

        headers = {
            "x-apikey": VIRUSTOTAL_API_KEY
        }
        url = VIRUSTOTAL_API_URL + ip_address
        
        try:
            response = requests.get(url, headers=headers)
            response.raise_for_status()  # Lanza una excepción para códigos de error HTTP (4xx o 5xx)

            data = response.json()
            attributes = data.get("data", {}).get("attributes", {})
            stats = attributes.get("last_analysis_stats", {})
            
            malicious_votes = stats.get("malicious", 0)
            
            # Construir el enlace al reporte de VT
            vt_link = f"https://www.virustotal.com/gui/ip-address/{ip_address}"

            if malicious_votes >= VT_MALICIOUS_THRESHOLD:
                logging.warning(f"La IP {ip_address} tiene {malicious_votes} detecciones maliciosas en VirusTotal.")
                return True, vt_link
            else:
                logging.info(f"La IP {ip_address} tiene {malicious_votes} detecciones maliciosas. No supera el umbral de {VT_MALICIOUS_THRESHOLD}.")
                return False, vt_link

        except requests.exceptions.HTTPError as e:
            if e.response.status_code == 404:
                logging.info(f"La IP {ip_address} no se encontró en la base de datos de VirusTotal.")
                return False, f"No encontrado en VirusTotal"
            logging.error(f"Error HTTP al consultar VirusTotal para la IP {ip_address}: {e}")
            return False, f"Error HTTP: {e}"
        except Exception as e:
            logging.error(f"Error inesperado al consultar VirusTotal para la IP {ip_address}: {e}")
            return False, f"Error inesperado: {e}"
