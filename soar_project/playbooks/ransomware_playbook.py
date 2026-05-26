import logging
import platform
import subprocess
from .base_playbook import BasePlaybook
from services.osint import OSINTService

class RansomwarePlaybook(BasePlaybook):
    """
    Playbook para responder a alertas de tráfico anómalo o exfiltración de datos,
    indicativos de un posible ataque de ransomware.
    """
    def __init__(self, incident_manager):
        super().__init__(incident_manager)
        self.osint_service = OSINTService()

    def run(self, alert_context):
        """
        Ejecuta los pasos de mitigación para una alerta de ransomware/tráfico anómalo.

        Pasos:
        1. Extrae la IP de origen de la alerta.
        2. Enriquece el contexto verificando la IP con un servicio OSINT (VirusTotal).
        3. Si la IP es maliciosa, simula el aislamiento del host.

        Args:
            alert_context (dict): El contexto de la alerta.
        """
        self.incident_manager.add_log("INFO", "Ejecutando playbook de Ransomware/Tráfico Anómalo.")
        
        source_ip = alert_context.get("source_ip")
        if not source_ip:
            self.incident_manager.add_log("WARN", "La alerta no contiene 'source_ip'. No se puede ejecutar el playbook.")
            return

        self.incident_manager.add_log("INFO", f"IP de origen identificada: {source_ip}.")

        # 1. Enriquecimiento con OSINT
        self.incident_manager.add_log("INFO", f"Consultando reputación de la IP {source_ip} en VirusTotal.")
        is_malicious, vt_link = self.osint_service.is_ip_malicious(source_ip)
        
        if is_malicious:
            self.incident_manager.add_log("WARN", f"La IP {source_ip} es considerada maliciosa. Procediendo a aislar el host. Detalles: {vt_link}")
            # 2. Simulación de aislamiento de red
            self._simulate_network_isolation(source_ip)
        else:
            self.incident_manager.add_log("INFO", f"La IP {source_ip} no parece ser maliciosa según VirusTotal. No se tomarán acciones de bloqueo. Detalles: {vt_link}")

    def _simulate_network_isolation(self, ip_address):
        """
        Simula el bloqueo de una IP a nivel de firewall.
        Imprime el comando que se ejecutaría en un entorno real.

        Args:
            ip_address (str): La dirección IP a bloquear.
        """
        try:
            system = platform.system()
            command = ""
            
            if system == "Linux":
                # Comando para iptables en Linux
                command = f"sudo iptables -A INPUT -s {ip_address} -j DROP"
                firewall_name = "iptables"
            elif system == "Windows":
                # Comando para el Firewall de Windows Defender
                rule_name = f"Block-SOAR-{ip_address}"
                command = f'netsh advfirewall firewall add rule name="{rule_name}" dir=in action=block remoteip={ip_address}'
                firewall_name = "Windows Defender Firewall"
            else:
                self.incident_manager.add_log("WARN", f"Sistema operativo '{system}' no soportado para simulación de firewall.")
                return

            self.incident_manager.add_log(
                "ACTION", 
                f"SIMULACIÓN: Aislamiento de red para la IP {ip_address}. "
                f"Comando para {firewall_name}: {command}"
            )
            
            # En un entorno real, se ejecutaría el comando con subprocess:
            # subprocess.run(command, shell=True, check=True)
            
            logging.info(f"Simulación de aislamiento de red para {ip_address} completada.")

        except Exception as e:
            error_message = f"Error al simular el aislamiento de red para {ip_address}: {e}"
            self.incident_manager.add_log("ERROR", error_message)
            logging.error(error_message)
