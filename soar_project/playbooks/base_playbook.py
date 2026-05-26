from abc import ABC, abstractmethod

class BasePlaybook(ABC):
    """
    Clase base abstracta para todos los playbooks.
    Define la estructura que debe seguir cada playbook.
    """
    def __init__(self, incident_manager):
        """
        Inicializa el playbook con un gestor de incidentes.

        Args:
            incident_manager (IncidentManager): La instancia para registrar acciones.
        """
        self.incident_manager = incident_manager

    @abstractmethod
    def run(self, alert_context):
        """
        Método principal que ejecuta la lógica del playbook.
        Debe ser implementado por cada clase de playbook concreta.

        Args:
            alert_context (dict): El diccionario completo de la alerta.
        """
        pass
