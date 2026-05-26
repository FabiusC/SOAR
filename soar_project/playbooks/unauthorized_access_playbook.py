import logging
import json
from .base_playbook import BasePlaybook
from core.config import USERS_DB_FILE

class UnauthorizedAccessPlaybook(BasePlaybook):
    """
    Playbook para responder a alertas de acceso no autorizado, como múltiples
    intentos de login fallidos seguidos de un éxito.
    """
    def run(self, alert_context):
        """
        Ejecuta los pasos de mitigación para una alerta de acceso no autorizado.

        Pasos:
        1. Extrae el nombre de usuario de la alerta.
        2. Bloquea la cuenta del usuario en la "base de datos" local.

        Args:
            alert_context (dict): El contexto de la alerta.
        """
        self.incident_manager.add_log("INFO", "Ejecutando playbook de Acceso No Autorizado.")
        
        username = alert_context.get("username")
        if not username:
            self.incident_manager.add_log("WARN", "La alerta no contiene 'username'. No se puede ejecutar el playbook.")
            return

        self.incident_manager.add_log("INFO", f"Usuario comprometido identificado: {username}.")

        # Bloquear la cuenta de usuario
        self._block_user_account(username)

    def _block_user_account(self, username):
        """
        Actualiza el archivo de base de datos de usuarios para cambiar el estado
        de un usuario a 'bloqueado'.

        Args:
            username (str): El nombre de usuario a bloquear.
        """
        try:
            # Cargar la base de datos de usuarios
            with open(USERS_DB_FILE, 'r') as f:
                users_data = json.load(f)

            user_found = False
            for user in users_data["users"]:
                if user["username"] == username:
                    if user["status"] == "active":
                        user["status"] = "bloqueado"
                        user_found = True
                        self.incident_manager.add_log(
                            "ACTION",
                            f"La cuenta del usuario '{username}' ha sido bloqueada exitosamente."
                        )
                    else:
                        self.incident_manager.add_log(
                            "INFO",
                            f"La cuenta del usuario '{username}' ya se encontraba en estado '{user['status']}'."
                        )
                        user_found = True # Se encontró pero no se cambió
                    break
            
            if not user_found:
                self.incident_manager.add_log("WARN", f"No se encontró al usuario '{username}' en la base de datos.")
                return

            # Guardar los cambios en el archivo
            with open(USERS_DB_FILE, 'w') as f:
                json.dump(users_data, f, indent=4)
            
            logging.info(f"La base de datos de usuarios ha sido actualizada. Usuario '{username}' bloqueado.")

        except FileNotFoundError:
            error_message = f"No se encontró el archivo de base de datos de usuarios en: {USERS_DB_FILE}"
            self.incident_manager.add_log("ERROR", error_message)
            logging.error(error_message)
        except json.JSONDecodeError:
            error_message = f"Error al decodificar el archivo JSON de usuarios: {USERS_DB_FILE}"
            self.incident_manager.add_log("ERROR", error_message)
            logging.error(error_message)
        except Exception as e:
            error_message = f"Error inesperado al bloquear la cuenta de usuario '{username}': {e}"
            self.incident_manager.add_log("ERROR", error_message)
            logging.error(error_message)
