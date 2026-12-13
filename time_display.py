def fmt_left(seconds: float) -> str:
    if 0 < seconds < 60:
        return "меньше минуты"
    seconds = max(0, int(seconds))
    h, rem = divmod(seconds, 3600)
    m, _ = divmod(rem, 60)
    if h:
        return f"{h} ч {m} мин"
    return f"{m} мин"


