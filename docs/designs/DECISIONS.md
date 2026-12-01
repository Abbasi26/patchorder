# Entscheidungen

## 2026-12-01 – KEV-Fristen

- Resttage sind vorzeichenbehaftet: gestern `-1`, heute `0`, morgen `1`.
- `kev_due` bleibt ein Ausgabealias von `kev_due_date`; die bestehenden Felder
  bleiben erhalten und drei neue CSV-Spalten werden hinten angehängt.
- `kev-overdue` erfasst nur vergangene Fristen. `kev-due:N` erfasst heute bis
  einschließlich Tag N und schließt überfällige Funde aus.
- Überfällige KEV-Funde stehen zuerst. Danach gelten Punkte absteigend, CVE-ID
  und Eintrags-ID aufsteigend; die Prioritätspunkte selbst ändern sich nicht.
- Fehlende oder ungültige Fristen bleiben unbekannt und lösen kein Frist-Gate aus.
