# Copyright (c) 2026 Sumit Gupta
# All rights reserved.
#
# DB Migration Audit Toolkit
# Multi-database connection manager for database migration assessment.
#
# Unauthorized copying, modification, distribution, or use of this
# software, in whole or in part, is prohibited without prior written
# permission from the copyright holder.



"""
report_generator.py

HTML report generator for heterogeneous database migration audits.

Author: Sumit Gupta
Purpose:
    Generate consolidated database migration audit reports.

Supported report sections:
    1. Executive Summary
    2. Schema Audit
    3. Datatype Audit
    4. Database Object Audit
    5. Row Count Audit
    6. Data Validation
    7. Privilege Audit
    8. Migration Risk Assessment
    9. Remediation Recommendations

The module generates reports locally and does not modify databases.
"""

import html
import json
import os

from datetime import datetime, timezone
from pathlib import Path


class ReportGenerator:
    """Generate consolidated HTML migration audit reports."""

    def __init__(
        self,
        output_dir="reports",
        report_title="Database Migration Audit Report"
    ):

        self.output_dir = Path(output_dir)
        self.report_title = report_title

        self.output_dir.mkdir(
            parents=True,
            exist_ok=True
        )

    # ---------------------------------------------------------
    # Formatting helpers
    # ---------------------------------------------------------

    @staticmethod
    def _escape(value):
        """Escape dynamic content before inserting it into HTML."""

        if value is None:
            return ""

        if isinstance(value, (dict, list, tuple)):
            value = json.dumps(
                value,
                indent=2,
                default=str
            )

        return html.escape(str(value))

    @staticmethod
    def _status_class(status):

        status = str(status or "INFO").upper()

        allowed = {
            "PASS": "pass",
            "SUCCESS": "pass",
            "LOW": "low",
            "INFO": "info",
            "WARNING": "warning",
            "MEDIUM": "medium",
            "HIGH": "high",
            "CRITICAL": "critical",
            "FAILED": "critical",
            "ERROR": "critical"
        }

        return allowed.get(status, "info")

    @classmethod
    def _status_badge(cls, status):

        status_text = str(status or "INFO").upper()

        css_class = cls._status_class(status_text)

        return (
            f'<span class="badge {css_class}">'
            f'{cls._escape(status_text)}'
            '</span>'
        )

    @staticmethod
    def _format_number(value):

        try:
            return f"{int(value):,}"
        except (TypeError, ValueError):
            return "N/A"

    @classmethod
    def _format_cell(cls, value):

        if value is None:
            return "<em>NULL</em>"

        if isinstance(value, (dict, list, tuple)):
            return (
                '<pre class="cell-json">'
                + cls._escape(value)
                + '</pre>'
            )

        return cls._escape(value)

    @classmethod
    def _render_table(cls, headers, rows):

        if not rows:

            return (
                '<p class="empty">'
                'No findings available for this section.'
                '</p>'
            )

        header_html = "".join(
            f"<th>{cls._escape(header)}</th>"
            for header in headers
        )

        body_html = []

        for row in rows:

            cells = []

            for value in row:
                cells.append(
                    f"<td>{cls._format_cell(value)}</td>"
                )

            body_html.append(
                "<tr>" + "".join(cells) + "</tr>"
            )

        return (
            '<div class="table-container">'
            '<table>'
            f"<thead><tr>{header_html}</tr></thead>"
            f"<tbody>{''.join(body_html)}</tbody>"
            '</table>'
            '</div>'
        )

    @staticmethod
    def _get_list(value):

        if value is None:
            return []

        if isinstance(value, list):
            return value

        if isinstance(value, tuple):
            return list(value)

        return [value]

    # ---------------------------------------------------------
    # Audit section rendering
    # ---------------------------------------------------------

    def _render_generic_audit(
        self,
        title,
        results,
        columns
    ):

        rows = []

        for item in self._get_list(results):

            if not isinstance(item, dict):
                rows.append([item])
                continue

            rows.append([
                item.get(column, "N/A")
                for column in columns
            ])

        return (
            f"<h3>{self._escape(title)}</h3>"
            + self._render_table(columns, rows)
        )

    def _render_schema(self, results):

        return self._render_generic_audit(
            "Schema Compatibility",
            results,
            [
                "table",
                "column",
                "status",
                "description"
            ]
        )

    def _render_datatypes(self, results):

        return self._render_generic_audit(
            "Datatype Compatibility",
            results,
            [
                "table",
                "column",
                "source_type",
                "target_type",
                "risk"
            ]
        )

    def _render_objects(self, results):

        return self._render_generic_audit(
            "Database Object Audit",
            results,
            [
                "object_type",
                "object_name",
                "status",
                "description"
            ]
        )

    def _render_rowcounts(self, results):

        return self._render_generic_audit(
            "Row Count Reconciliation",
            results,
            [
                "table",
                "source_count",
                "target_count",
                "variance",
                "status"
            ]
        )

    # ---------------------------------------------------------
    # Data validation rendering
    # ---------------------------------------------------------

    def _render_data_validation(self, results):

        summary_rows = []
        mismatch_rows = []

        for item in self._get_list(results):

            summary_rows.append([
                item.get("table", "N/A"),
                item.get("compared_rows", 0),
                item.get("missing_target_rows", 0),
                item.get("extra_target_rows", 0),
                item.get("differing_rows", 0),
                item.get("status", "N/A")
            ])

            for mismatch in item.get("mismatch_details", []):

                mismatch_rows.append([
                    item.get("table", "N/A"),
                    mismatch.get("type", "N/A"),
                    mismatch.get("primary_key", "N/A"),
                    mismatch.get("columns", "N/A")
                ])

        summary_html = self._render_table(
            [
                "Table",
                "Compared Rows",
                "Missing Target",
                "Extra Target",
                "Differing Rows",
                "Status"
            ],
            summary_rows
        )

        details_html = self._render_table(
            [
                "Table",
                "Mismatch Type",
                "Primary Key",
                "Affected Columns"
            ],
            mismatch_rows
        )

        return (
            "<h3>Data Validation Summary</h3>"
            + summary_html
            + "<h3>Data Validation Details</h3>"
            + details_html
        )

    # ---------------------------------------------------------
    # Privilege rendering
    # ---------------------------------------------------------

    def _render_privileges(self, results):

        sections = []

        if not isinstance(results, dict):
            return "<p>No privilege results available.</p>"

        for category in [
            "users",
            "system_privileges",
            "object_privileges",
            "role_grants"
        ]:

            category_result = results.get(category, {})

            if not isinstance(category_result, dict):
                continue

            missing = category_result.get(
                "missing_in_target", []
            )

            extra = category_result.get(
                "extra_in_target", []
            )

            rows = []

            for item in missing:
                rows.append([
                    "Missing in Target",
                    item
                ])

            for item in extra:
                rows.append([
                    "Extra in Target",
                    item
                ])

            sections.append(
                f"<h3>{self._escape(category.replace('_', ' ').title())}</h3>"
                + self._render_table(
                    ["Difference", "Privilege or Account"],
                    rows
                )
            )

        return "".join(sections)

    # ---------------------------------------------------------
    # Risk assessment rendering
    # ---------------------------------------------------------

    def _render_risk(self, risk_report):

        if not isinstance(risk_report, dict):
            return "<p>Risk assessment unavailable.</p>"

        risk_score = risk_report.get(
            "risk_score",
            "N/A"
        )

        risk_level = risk_report.get(
            "risk_level",
            "N/A"
        )

        findings = risk_report.get("findings", [])

        category_scores = risk_report.get(
            "category_scores",
            {}
        )

        category_rows = [
            [category, score]
            for category, score in category_scores.items()
        ]

        finding_rows = []

        for finding in findings:

            finding_rows.append([
                finding.get("category", "N/A"),
                finding.get("severity", "N/A"),
                finding.get("description", "N/A"),
                finding.get("recommendation", "N/A")
            ])

        return f"""
        <div class="risk-overview">
            <div class="risk-card">
                <span class="risk-label">Overall Risk Score</span>
                <strong>{self._escape(risk_score)}/100</strong>
            </div>

            <div class="risk-card">
                <span class="risk-label">Risk Classification</span>
                {self._status_badge(risk_level)}
            </div>

            <div class="risk-card">
                <span class="risk-label">Total Findings</span>
                <strong>{self._format_number(len(findings))}</strong>
            </div>
        </div>

        <h3>Risk by Audit Category</h3>
        {self._render_table(
            ["Category", "Risk Score"],
            category_rows
        )}

        <h3>Risk Findings and Recommendations</h3>
        {self._render_table(
            [
                "Category",
                "Severity",
                "Finding",
                "Recommendation"
            ],
            finding_rows
        )}

        <h3>Migration Recommendation</h3>

        <div class="recommendation">
            {self._escape(
                risk_report.get(
                    "migration_recommendation",
                    "Review audit findings before cutover."
                )
            )}
        </div>
        """

    # ---------------------------------------------------------
    # Executive summary
    # ---------------------------------------------------------

    def _render_executive_summary(
        self,
        audit_results,
        risk_report
    ):

        sections = [
            "schema",
            "datatype",
            "object",
            "rowcount",
            "data_validation",
            "privilege"
        ]

        audit_count = sum(
            1
            for category in sections
            if category in audit_results
        )

        risk_level = risk_report.get(
            "risk_level",
            "NOT ASSESSED"
        )

        risk_score = risk_report.get(
            "risk_score",
            "N/A"
        )

        total_findings = risk_report.get(
            "total_findings",
            0
        )

        return f"""
        <div class="summary-grid">

            <div class="summary-card">
                <span>Audit Categories Supplied</span>
                <strong>{audit_count}/6</strong>
            </div>

            <div class="summary-card">
                <span>Migration Risk Score</span>
                <strong>{self._escape(risk_score)}</strong>
            </div>

            <div class="summary-card">
                <span>Risk Classification</span>
                {self._status_badge(risk_level)}
            </div>

            <div class="summary-card">
                <span>Total Risk Findings</span>
                <strong>{self._format_number(total_findings)}</strong>
            </div>

        </div>

        <p>
            This report consolidates database migration audit results
            and highlights compatibility, data integrity, and
            security issues identified during assessment.
        </p>
        """

    # ---------------------------------------------------------
    # HTML document
    # ---------------------------------------------------------

    def _build_html(
        self,
        audit_results,
        risk_report,
        metadata=None
    ):

        metadata = metadata or {}

        generated_at = datetime.now(
            timezone.utc
        ).strftime("%Y-%m-%d %H:%M:%S UTC")

        source_database = metadata.get(
            "source_database",
            "Not specified"
        )

        target_database = metadata.get(
            "target_database",
            "Not specified"
        )

        sections = [
            (
                "Schema Audit",
                self._render_schema(
                    audit_results.get("schema", [])
                )
            ),
            (
                "Datatype Audit",
                self._render_datatypes(
                    audit_results.get("datatype", [])
                )
            ),
            (
                "Object Audit",
                self._render_objects(
                    audit_results.get("object", [])
                )
            ),
            (
                "Row Count Audit",
                self._render_rowcounts(
                    audit_results.get("rowcount", [])
                )
            ),
            (
                "Data Validation",
                self._render_data_validation(
                    audit_results.get("data_validation", [])
                )
            ),
            (
                "Privilege Audit",
                self._render_privileges(
                    audit_results.get("privilege", {})
                )
            ),
            (
                "Migration Risk Assessment",
                self._render_risk(risk_report)
            )
        ]

        sections_html = []

        for index, (title, content) in enumerate(sections, start=1):

            sections_html.append(
                f"""
                <section id="section-{index}">
                    <h2>{self._escape(title)}</h2>
                    {content}
                </section>
                """
            )

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">

<meta name="viewport"
      content="width=device-width, initial-scale=1.0">

<title>{self._escape(self.report_title)}</title>

<style>

:root {{
    --background: #f4f6f9;
    --surface: #ffffff;
    --text: #263238;
    --muted: #64748b;
    --border: #dce3eb;
    --primary: #174a7e;
}}

* {{
    box-sizing: border-box;
}}

body {{
    margin: 0;
    padding: 24px;
    font-family: Arial, Helvetica, sans-serif;
    background: var(--background);
    color: var(--text);
    line-height: 1.6;
}}

.container {{
    max-width: 1200px;
    margin: auto;
}}

header {{
    background: #173b63;
    color: white;
    padding: 30px;
    border-radius: 10px;
    margin-bottom: 24px;
}}

header h1 {{
    margin-top: 0;
}}

.metadata {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 12px;
    margin-top: 20px;
}}

.metadata-item {{
    background: rgba(255,255,255,0.12);
    padding: 12px;
    border-radius: 6px;
    overflow-wrap: anywhere;
}}

section {{
    background: var(--surface);
    padding: 24px;
    margin-bottom: 20px;
    border: 1px solid var(--border);
    border-radius: 8px;
}}

h2 {{
    color: var(--primary);
    border-bottom: 2px solid var(--border);
    padding-bottom: 10px;
}}

h3 {{
    margin-top: 28px;
}}

.summary-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 16px;
}}

.summary-card, .risk-card {{
    padding: 18px;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: #f9fbfd;
    display: flex;
    flex-direction: column;
    gap: 8px;
}}

.summary-card strong, .risk-card strong {{
    font-size: 24px;
}}

.risk-overview {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 16px;
}}

.risk-label {{
    color: var(--muted);
}}

.badge {{
    display: inline-block;
    width: fit-content;
    padding: 5px 11px;
    border-radius: 5px;
    font-size: 12px;
    font-weight: bold;
}}

.pass, .low {{
    background: #dcfce7;
    color: #166534;
}}

.info {{
    background: #e2e8f0;
    color: #334155;
}}

.warning, .medium {{
    background: #fef3c7;
    color: #92400e;
}}

.high {{
    background: #ffedd5;
    color: #9a3412;
}}

.critical {{
    background: #fee2e2;
    color: #991b1b;
}}

.table-container {{
    width: 100%;
    overflow-x: auto;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    margin-top: 12px;
    font-size: 13px;
}}

th, td {{
    text-align: left;
    padding: 11px;
    border: 1px solid var(--border);
    vertical-align: top;
    overflow-wrap: anywhere;
}}

th {{
    background: #edf2f7;
}}

tr:nth-child(even) {{
    background: #fafbfc;
}}

.cell-json {{
    white-space: pre-wrap;
    margin: 0;
    font-size: 12px;
}}

.empty {{
    color: var(--muted);
    font-style: italic;
}}

.recommendation {{
    padding: 18px;
    background: #edf2f7;
    border-left: 4px solid var(--primary);
    border-radius: 5px;
    font-weight: bold;
}}

footer {{
    text-align: center;
    padding: 20px;
    color: var(--muted);
    font-size: 12px;
}}

@media print {{
    body {{
        background: white;
        padding: 0;
    }}

    section {{
        break-inside: avoid;
    }}

    header {{
        background: white;
        color: black;
        border: 1px solid var(--border);
    }}
}}

</style>
</head>

<body>

<div class="container">

<header>

<h1>{self._escape(self.report_title)}</h1>

<p>
Heterogeneous Database Migration Assessment
</p>

<div class="metadata">

    <div class="metadata-item">
        <strong>Source Database</strong><br>
        {self._escape(source_database)}
    </div>

    <div class="metadata-item">
        <strong>Target Database</strong><br>
        {self._escape(target_database)}
    </div>

    <div class="metadata-item">
        <strong>Generated</strong><br>
        {self._escape(generated_at)}
    </div>

    <div class="metadata-item">
        <strong>Author</strong><br>
        Sumit Gupta
    </div>

</div>

</header>

<section>

<h2>Executive Summary</h2>

{self._render_executive_summary(
    audit_results,
    risk_report
)}

</section>

{''.join(sections_html)}

<footer>

<p>
Database Migration Audit Toolkit |
Author: Sumit Gupta
</p>

<p>
Confidentiality: This report may contain database metadata
and security assessment information. Handle according to
your organization's information security policies.
</p>

</footer>

</div>

</body>
</html>
"""

    # ---------------------------------------------------------
    # Public report generation methods
    # ---------------------------------------------------------

    def generate_html_report(
        self,
        audit_results,
        risk_report,
        filename=None,
        metadata=None
    ):

        if not isinstance(audit_results, dict):
            raise ValueError(
                "audit_results must be a dictionary."
            )

        if not isinstance(risk_report, dict):
            raise ValueError(
                "risk_report must be a dictionary."
            )

        if filename is None:

            timestamp = datetime.now(
                timezone.utc
            ).strftime("%Y%m%d_%H%M%S")

            filename = (
                f"migration_audit_report_{timestamp}.html"
            )

        # Prevent directory traversal through a supplied filename.
        filename = Path(filename)

        if filename.name != str(filename):
            raise ValueError(
                "filename must be a simple filename, "
                "not a path."
            )

        if filename.suffix.lower() != ".html":
            raise ValueError(
                "Report filename must have an .html extension."
            )

        output_path = self.output_dir / filename.name

        html_content = self._build_html(
            audit_results,
            risk_report,
            metadata
        )

        with output_path.open(
            "w",
            encoding="utf-8"
        ) as report_file:

            report_file.write(html_content)

        return str(output_path.resolve())

    def generate_json_report(
        self,
        audit_results,
        risk_report,
        filename="migration_audit_report.json",
        metadata=None
    ):

        filename = Path(filename)

        if filename.name != str(filename):
            raise ValueError(
                "filename must be a simple filename."
            )

        if filename.suffix.lower() != ".json":
            raise ValueError(
                "JSON report filename must end with .json."
            )

        report_data = {
            "report_title": self.report_title,
            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "metadata": metadata or {},
            "audit_results": audit_results,
            "risk_assessment": risk_report
        }

        output_path = self.output_dir / filename.name

        with output_path.open(
            "w",
            encoding="utf-8"
        ) as report_file:

            json.dump(
                report_data,
                report_file,
                indent=4,
                default=str
            )

        return str(output_path.resolve())


if __name__ == "__main__":

    sample_audit_results = {

        "schema": [
            {
                "table": "EMPLOYEES",
                "column": "EMPLOYEE_ID",
                "status": "PASS",
                "description": "Column definition matched."
            }
        ],

        "datatype": [
            {
                "table": "EMPLOYEES",
                "column": "SALARY",
                "source_type": "NUMBER(12,2)",
                "target_type": "NUMERIC(12,2)",
                "risk": "LOW"
            }
        ],

        "object": [
            {
                "object_type": "TABLE",
                "object_name": "EMPLOYEES",
                "status": "PASS",
                "description": "Object exists in target."
            }
        ],

        "rowcount": [
            {
                "table": "EMPLOYEES",
                "source_count": 10000,
                "target_count": 9990,
                "variance": -10,
                "status": "CRITICAL"
            }
        ],

        "data_validation": [
            {
                "table": "EMPLOYEES",
                "compared_rows": 9980,
                "missing_target_rows": 10,
                "extra_target_rows": 0,
                "differing_rows": 5,
                "status": "CRITICAL",
                "mismatch_details": [
                    {
                        "type": "MISSING_TARGET_ROW",
                        "primary_key": [10025]
                    },
                    {
                        "type": "DATA_MISMATCH",
                        "primary_key": [10040],
                        "columns": ["SALARY"]
                    }
                ]
            }
        ],

        "privilege": {
            "users": {
                "missing_in_target": ["REPORT_USER"],
                "extra_in_target": []
            },
            "system_privileges": {
                "missing_in_target": [],
                "extra_in_target": []
            },
            "object_privileges": {
                "missing_in_target": [],
                "extra_in_target": []
            },
            "role_grants": {
                "missing_in_target": [],
                "extra_in_target": []
            }
        }
    }

    sample_risk_report = {
        "risk_score": 41.25,
        "risk_level": "CRITICAL",
        "total_findings": 3,
        "category_scores": {
            "schema": 0,
            "datatype": 25,
            "object": 0,
            "rowcount": 75,
            "data_validation": 100,
            "privilege": 75
        },
        "findings": [
            {
                "category": "rowcount",
                "severity": "CRITICAL",
                "description": "Target has fewer rows.",
                "recommendation": "Investigate incomplete loads."
            },
            {
                "category": "data_validation",
                "severity": "CRITICAL",
                "description": "Data discrepancies detected.",
                "recommendation": "Investigate affected records."
            }
        ],
        "migration_recommendation": (
            "DO NOT PROCEED WITHOUT REMEDIATION"
        )
    }

    generator = ReportGenerator(
        output_dir="reports"
    )

    metadata = {
        "source_database": "Oracle 19c",
        "target_database": "PostgreSQL 16",
        "migration_project": "Oracle to PostgreSQL Migration"
    }

    html_report = generator.generate_html_report(
        audit_results=sample_audit_results,
        risk_report=sample_risk_report,
        metadata=metadata
    )

    json_report = generator.generate_json_report(
        audit_results=sample_audit_results,
        risk_report=sample_risk_report,
        metadata=metadata
    )

    print("HTML Report:", html_report)
    print("JSON Report:", json_report)
