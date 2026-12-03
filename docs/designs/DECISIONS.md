# Entscheidungen

## 2026-12-03 – KEV-Fristen

- `kev_days_until_due` ist vorzeichenbehaftet; `kev_overdue_days` bleibt kompatibel.
- `kev_due` ergänzt `kev_due_date` als Ausgabealias, ohne bestehende Felder zu entfernen.
- `kev-due:N` schließt heute fällige und bereits überfällige Funde ein.
- Überfällige KEV-Funde stehen in Berichten und Aktionsgruppen vor allen übrigen Funden.
- Explizite Stichtage werden vor Datenzugriffen strikt als `YYYY-MM-DD` validiert.
