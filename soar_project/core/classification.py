import logging

def classify_alert(alert):
    """
    Clasifica una alerta y le asigna un nivel de severidad.

    Reglas de Clasificación:
    - Si la alerta es de tipo 'DATA_EXFILTRATION' y el origen es un servidor ERP,
      se clasifica como 'ALTA'.
    - Cualquier otra alerta se clasifica como 'MEDIA' por defecto.

    Args:
        alert (dict): La alerta a clasificar.

    Returns:
        str: El nivel de severidad ('ALTA', 'MEDIA', 'BAJA').
    """
    try:
        alert_type = alert.get("type")
        hostname = alert.get("hostname", "").upper()

        # Regla 1: Exfiltración de datos desde el ERP.
        if alert_type == "DATA_EXFILTRATION" and "ERP" in hostname:
            logging.info(f"Clasificación: Alerta {alert.get('alert_id')} marcada como SEVERIDAD ALTA debido a exfiltración desde ERP.")
            return "ALTA"

        # Regla por defecto para otros tipos de alerta.
        # Podrían añadirse más reglas aquí.
        if alert_type in ["ANOMALOUS_TRAFFIC", "UNAUTHORIZED_ACCESS"]:
            return "MEDIA"

        return "BAJA"
        
    except Exception as e:
        logging.error(f"Error al clasificar la alerta {alert.get('alert_id')}: {e}")
        return "INDETERMINADA"
