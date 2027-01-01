# Copyright (c) 2026 Sumit Gupta
# All rights reserved.
#
# DB Migration Audit Toolkit
# Multi-database connection manager for database migration assessment.
#
# Unauthorized copying, modification, distribution, or use of this
# software, in whole or in part, is prohibited without prior written
# permission from the copyright holder


"""
migration_risk.py

Migration risk assessment engine for heterogeneous database migrations.

Author: Sumit Gupta
Purpose:
    Consolidate database migration audit results into a weighted
    risk score, severity classification, and remediation plan.

Risk levels:
    LOW
    MEDIUM
    HIGH
    CRITICAL

This module analyzes audit results only. It does not modify databases.
"""


class MigrationRisk:

    DEFAULT_WEIGHTS = {
        "schema": 20,
        "datatype": 20,
        "object": 15,
        "rowcount": 15,
        "data_validation": 20,
        "privilege": 10
    }

    SEVERITY_POINTS = {
        "PASS": 0,
        "INFO": 0,
        "LOW": 1,
        "WARNING": 2,
        "MEDIUM": 2,
        "HIGH": 3,
        "CRITICAL": 4
    }

    def __init__(self, weights=None):

        self.weights = (
            weights.copy()
            if weights is not None
            else self.DEFAULT_WEIGHTS.copy()
        )

        self._validate_weights()

    def _validate_weights(self):

        required = set(self.DEFAULT_WEIGHTS)

        if set(self.weights) != required:
            raise ValueError(
                "Weights must contain exactly these categories: "
                f"{sorted(required)}"
            )

        if any(
            not isinstance(weight, (int, float))
            or isinstance(weight, bool)
            or weight < 0
            for weight in self.weights.values()
        ):
            raise ValueError(
                "Weights must be non-negative numeric values."
            )

        if sum(self.weights.values()) <= 0:
            raise ValueError(
                "At least one risk weight must be greater than zero."
            )

    @staticmethod
    def _as_list(value):

        if value is None:
            return []

        if isinstance(value, list):
            return value

        if isinstance(value, tuple):
            return list(value)

        return [value]

    @staticmethod
    def _status(value):

        if value is None:
            return "INFO"

        return str(value).strip().upper()

    def _severity_score(self, status):

        return self.SEVERITY_POINTS.get(
            self._status(status),
            2
        )

    @staticmethod
    def _finding(
        category,
        severity,
        description,
        recommendation
    ):

        return {
            "category": category,
            "severity": severity,
            "description": description,
            "recommendation": recommendation
        }

    # ---------------------------------------------------------
    # Schema assessment
    # ---------------------------------------------------------

    def assess_schema(self, results):

        findings = []

        for item in self._as_list(results):

            status = self._status(item.get("status"))

            if status in ("PASS", "INFO"):
                continue

            findings.append(
                self._finding(
                    "schema",
                    status,
                    item.get(
                        "description",
                        "Schema compatibility issue detected."
                    ),
                    "Review table definitions, column attributes, "
                    "primary keys, and target schema mappings."
                )
            )

        return findings

    # ---------------------------------------------------------
    # Datatype assessment
    # ---------------------------------------------------------

    def assess_datatypes(self, results):

        findings = []

        for item in self._as_list(results):

            status = self._status(
                item.get("risk", item.get("status"))
            )

            if status in ("PASS", "LOW", "INFO"):
                continue

            findings.append(
                self._finding(
                    "datatype",
                    status,
                    item.get(
                        "description",
                        "Datatype compatibility issue detected."
                    ),
                    "Review datatype mapping, precision, scale, "
                    "length semantics, and conversion behavior."
                )
            )

        return findings

    # ---------------------------------------------------------
    # Object assessment
    # ---------------------------------------------------------

    def assess_objects(self, results):

        findings = []

        for item in self._as_list(results):

            status = self._status(item.get("status"))

            if status in ("PASS", "INFO"):
                continue

            findings.append(
                self._finding(
                    "object",
                    status,
                    item.get(
                        "description",
                        "Database object migration issue detected."
                    ),
                    "Review missing or incompatible database objects, "
                    "including indexes, views, sequences, and routines."
                )
            )

        return findings

    # ---------------------------------------------------------
    # Row-count assessment
    # ---------------------------------------------------------

    def assess_rowcounts(self, results):

        findings = []

        for item in self._as_list(results):

            source_count = item.get("source_count")
            target_count = item.get("target_count")

            if source_count is None or target_count is None:
                severity = "HIGH"
                description = (
                    "Row-count validation could not be completed."
                )

            elif source_count == target_count:
                continue

            elif target_count < source_count:
                severity = "CRITICAL"
                description = (
                    f"Target contains {source_count - target_count} "
                    "fewer rows than the source."
                )

            else:
                severity = "HIGH"
                description = (
                    f"Target contains {target_count - source_count} "
                    "additional rows compared with the source."
                )

            findings.append(
                self._finding(
                    "rowcount",
                    severity,
                    description,
                    "Investigate incomplete loads, duplicate records, "
                    "filters, and replication synchronization."
                )
            )

        return findings

    # ---------------------------------------------------------
    # Data validation assessment
    # ---------------------------------------------------------

    def assess_data_validation(self, results):

        findings = []

        for item in self._as_list(results):

            missing = item.get("missing_target_rows", 0)
            extra = item.get("extra_target_rows", 0)
            differing = item.get("differing_rows", 0)

            if missing or extra or differing:

                findings.append(
                    self._finding(
                        "data_validation",
                        "CRITICAL",
                        (
                            f"Data discrepancies detected: "
                            f"{missing} missing target rows, "
                            f"{extra} extra target rows, "
                            f"{differing} differing rows."
                        ),
                        "Identify affected primary keys, investigate "
                        "data conversion and replication errors, "
                        "and repeat validation after remediation."
                    )
                )

            elif self._status(item.get("status")) != "PASS":

                findings.append(
                    self._finding(
                        "data_validation",
                        "HIGH",
                        "Data validation did not complete successfully.",
                        "Resolve validation errors and rerun the "
                        "comparison before migration approval."
                    )
                )

        return findings

    # ---------------------------------------------------------
    # Privilege assessment
    # ---------------------------------------------------------

    def assess_privileges(self, results):

        findings = []

        if not results:
            return findings

        categories = [
            "users",
            "system_privileges",
            "object_privileges",
            "role_grants"
        ]

        for category in categories:

            category_results = results.get(category, {})

            missing = category_results.get(
                "missing_in_target", []
            )

            extra = category_results.get(
                "extra_in_target", []
            )

            if missing:

                findings.append(
                    self._finding(
                        "privilege",
                        "HIGH",
                        (
                            f"{len(missing)} missing target "
                            f"security entries in {category}."
                        ),
                        "Review the missing security entries and "
                        "implement approved least-privilege mappings."
                    )
                )

            if extra:

                findings.append(
                    self._finding(
                        "privilege",
                        "HIGH",
                        (
                            f"{len(extra)} additional target "
                            f"security entries in {category}."
                        ),
                        "Review additional target permissions, "
                        "roles, and accounts for excessive access."
                    )
                )

        return findings

    # ---------------------------------------------------------
    # Risk calculation
    # ---------------------------------------------------------

    def calculate_risk(self, audit_results):

        assessors = {
            "schema": self.assess_schema,
            "datatype": self.assess_datatypes,
            "object": self.assess_objects,
            "rowcount": self.assess_rowcounts,
            "data_validation": self.assess_data_validation,
            "privilege": self.assess_privileges
        }

        findings = []
        category_scores = {}

        total_weight = sum(self.weights.values())

        for category, assessor in assessors.items():

            category_results = audit_results.get(
                category,
                []
            )

            category_findings = assessor(category_results)

            findings.extend(category_findings)

            if category_findings:

                highest_severity = max(
                    self._severity_score(
                        item["severity"]
                    )
                    for item in category_findings
                )

            else:
                highest_severity = 0

            category_scores[category] = round(
                (
                    highest_severity / 4
                ) * 100,
                2
            )

        weighted_score = sum(
            category_scores[category] * self.weights[category]
            for category in self.weights
        ) / total_weight

        weighted_score = round(weighted_score, 2)

        if weighted_score >= 75:
            risk_level = "CRITICAL"

        elif weighted_score >= 50:
            risk_level = "HIGH"

        elif weighted_score >= 25:
            risk_level = "MEDIUM"

        else:
            risk_level = "LOW"

        # A critical data-integrity discrepancy must not be
        # hidden by a low aggregate score.
        critical_data_issue = any(
            item["category"] == "data_validation"
            and item["severity"] == "CRITICAL"
            for item in findings
        )

        if critical_data_issue:
            risk_level = "CRITICAL"

        return {
            "risk_score": weighted_score,
            "risk_level": risk_level,
            "category_scores": category_scores,
            "weights": self.weights.copy(),
            "total_findings": len(findings),
            "findings": findings,
            "migration_recommendation": (
                "DO NOT PROCEED WITHOUT REMEDIATION"
                if risk_level == "CRITICAL"
                else (
                    "REMEDIATE HIGH-RISK ITEMS BEFORE CUTOVER"
                    if risk_level == "HIGH"
                    else (
                        "REVIEW AND RESOLVE IDENTIFIED ISSUES"
                        if risk_level == "MEDIUM"
                        else "ELIGIBLE FOR FURTHER MIGRATION READINESS REVIEW"
                    )
                )
            )
        }


if __name__ == "__main__":

    import json

    sample_audit_results = {

        "schema": [],

        "datatype": [],

        "object": [],

        "rowcount": [
            {
                "table": "EMPLOYEES",
                "source_count": 10000,
                "target_count": 9990
            }
        ],

        "data_validation": [
            {
                "table": "EMPLOYEES",
                "compared_rows": 9980,
                "missing_target_rows": 10,
                "extra_target_rows": 0,
                "differing_rows": 5,
                "status": "CRITICAL"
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

    risk_engine = MigrationRisk()

    report = risk_engine.calculate_risk(
        sample_audit_results
    )

    print(json.dumps(report, indent=4))
