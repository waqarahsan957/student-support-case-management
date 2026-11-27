# Design diagrams

| File | Diagram | What it shows |
|------|---------|---------------|
| `1_dfd_level0.png` | DFD level 0 (context) | The system as one process and the three external entities (student, support officer, administrator) with the data that flows between them |
| `2_dfd_level1.png` | DFD level 1 | The six main processes, the data stores (D1 to D4) and the trust boundaries TB0 (browser to application) and TB2 (application to storage), with TB1 inside every process. Encrypted flows are shown in green |
| `3_use_cases.png` | UML use case diagram | What each role can do, including one «include» and one «extend» relationship |
| `4_class_data_model.png` | UML class diagram | The tables of `support.db` and `audit.db`, keys, encrypted fields and relationships |
| `5_sequence_new_case.png` | UML sequence diagram | The order of security checks when a student submits a request: CSRF, login and role, validation, encryption, parameterised insert, hash-chained audit, single commit |

Each diagram is provided as PNG (for the report) and SVG (scalable, for zooming in).
