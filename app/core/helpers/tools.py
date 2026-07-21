import json
from typing import Any

INTEGER_FIELDS = {
    "prefijoPenal",
    "tramaInt",
    "modulo",
    "fechaHora",
    "fechaHoraReporte",
    "estadoInterruptor",
    "valida",
    "paraEstadistica",
    "idInventario",
    "cio",
    "idPuntoBloqueo",
    "freeze",
    "rsi_potencia",
}

FLOAT_FIELDS = {
    "potencia",
    "std_potencia",
    "temperatura",
    "std_temperatura",
    "voltaje",
    "std_voltaje",
    "corriente",
    "std_corriente",
    "vswr",
}


def normalize_redis_state(
    state: dict[str, str],
) -> dict[str, Any]:
    result: dict[str, Any] = {}

    for key, value in state.items():
        if key in INTEGER_FIELDS:
            try:
                result[key] = int(value)
            except (TypeError, ValueError):
                result[key] = None

        elif key in FLOAT_FIELDS:
            try:
                result[key] = float(value)
            except (TypeError, ValueError):
                result[key] = None

        elif key in {
            "potencias",
            "temperaturas",
            "voltajes",
            "corrientes",
        }:
            try:
                result[key] = json.loads(value)
            except (json.JSONDecodeError, TypeError):
                result[key] = value

        else:
            result[key] = value

    return result


def flatten_payload(payload: Any) -> list[dict]:
    """
    Convierte estructuras como:
    [[{...}, {...}]]
    en:
    [{...}, {...}]
    """
    if not isinstance(payload, list):
        return []

    result: list[dict] = []

    for item in payload:
        if isinstance(item, list):
            for nested_item in item:
                if isinstance(nested_item, dict):
                    result.append(nested_item)

        elif isinstance(item, dict):
            result.append(item)

    return result


def normalize_redis_value(value: Any) -> str:
    if value is None:
        return ""

    if isinstance(value, bool):
        return "1" if value else "0"

    if isinstance(value, (dict, list)):
        return json.dumps(
            value,
            ensure_ascii=False,
            separators=(",", ":"),
        )

    return str(value)
