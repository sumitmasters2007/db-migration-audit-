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
privilege_audit.py

Database privilege and security comparison for heterogeneous migrations.

Supported databases:
    Oracle
    PostgreSQL
    MySQL
    Microsoft SQL Server

Read-only security assessment.
"""

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError


class PrivilegeAuditError(Exception):
    """Privilege audit execution error."""
    pass


class PrivilegeAudit:

    def __init__(
        self,
        source_engine,
        target_engine,
        source_db_type,
        target_db_type
    ):

        self.source_engine = source_engine
        self.target_engine = target_engine

        self.source_db_type = source_db_type.lower()
        self.target_db_type = target_db_type.lower()

        self.supported_databases = {
            "oracle",
            "postgresql",
            "mysql",
            "mssql",
            "sqlserver"
        }

        for db_type in [
            self.source_db_type,
            self.target_db_type
        ]:
            if db_type not in self.supported_databases:
                raise ValueError(
                    f"Unsupported database type: {db_type}"
                )

    # ---------------------------------------------------------
    # Database-specific privilege queries
    # ---------------------------------------------------------

    def _get_oracle_privileges(self, connection):

        queries = {
            "users": """
                SELECT username
                FROM all_users
            """,

            "system_privileges": """
                SELECT grantee, privilege, admin_option
                FROM dba_sys_privs
            """,

            "object_privileges": """
                SELECT
                    grantee,
                    owner,
                    table_name,
                    privilege,
                    grantable
                FROM dba_tab_privs
            """,

            "role_grants": """
                SELECT
                    grantee,
                    granted_role,
                    admin_option,
                    default_role
                FROM dba_role_privs
            """
        }

        return self._execute_queries(connection, queries)

    def _get_postgresql_privileges(self, connection):

        queries = {
            "users": """
                SELECT rolname
                FROM pg_roles
                WHERE rolcanlogin = TRUE
            """,

            "system_privileges": """
                SELECT
                    rolname,
                    'SUPERUSER' AS privilege,
                    rolsuper::text AS enabled
                FROM pg_roles
                WHERE rolsuper = TRUE

                UNION ALL

                SELECT
                    rolname,
                    'CREATEDB' AS privilege,
                    rolcreatedb::text AS enabled
                FROM pg_roles
                WHERE rolcreatedb = TRUE

                UNION ALL

                SELECT
                    rolname,
                    'CREATEROLE' AS privilege,
                    rolcreaterole::text AS enabled
                FROM pg_roles
                WHERE rolcreaterole = TRUE

                UNION ALL

                SELECT
                    rolname,
                    'REPLICATION' AS privilege,
                    rolreplication::text AS enabled
                FROM pg_roles
                WHERE rolreplication = TRUE
            """,

            "object_privileges": """
                SELECT
                    grantee,
                    table_schema AS owner,
                    table_name,
                    privilege_type AS privilege,
                    is_grantable AS grantable
                FROM information_schema.role_table_grants
            """,

            "role_grants": """
                SELECT
                    member_role.rolname AS grantee,
                    granted_role.rolname AS granted_role,
                    membership.admin_option,
                    TRUE AS default_role
                FROM pg_auth_members membership
                JOIN pg_roles granted_role
                    ON granted_role.oid = membership.roleid
                JOIN pg_roles member_role
                    ON member_role.oid = membership.member
            """
        }

        return self._execute_queries(connection, queries)

    def _get_mysql_privileges(self, connection):

        queries = {
            "users": """
                SELECT CONCAT(user, '@', host) AS username
                FROM mysql.user
            """,

            "system_privileges": """
                SELECT
                    GRANTEE AS grantee,
                    PRIVILEGE_TYPE AS privilege,
                    IS_GRANTABLE AS grantable
                FROM information_schema.USER_PRIVILEGES
            """,

            "object_privileges": """
                SELECT
                    GRANTEE AS grantee,
                    TABLE_SCHEMA AS owner,
                    TABLE_NAME AS table_name,
                    PRIVILEGE_TYPE AS privilege,
                    IS_GRANTABLE AS grantable
                FROM information_schema.TABLE_PRIVILEGES
            """,

            "role_grants": """
                SELECT
                    FROM_USER AS grantee,
                    TO_USER AS granted_role,
                    WITH_ADMIN_OPTION AS admin_option
                FROM mysql.role_edges
            """
        }

        return self._execute_queries(connection, queries)

    def _get_mssql_privileges(self, connection):

        queries = {
            "users": """
                SELECT name AS username
                FROM sys.database_principals
                WHERE type IN ('S', 'U', 'G', 'E', 'X')
            """,

            "system_privileges": """
                SELECT
                    USER_NAME(grantee_principal_id) AS grantee,
                    permission_name AS privilege,
                    state_desc AS permission_state
                FROM sys.database_permissions
                WHERE class = 0
            """,

            "object_privileges": """
                SELECT
                    USER_NAME(grantee_principal_id) AS grantee,
                    OBJECT_SCHEMA_NAME(major_id) AS owner,
                    OBJECT_NAME(major_id) AS table_name,
                    permission_name AS privilege,
                    state_desc AS permission_state
                FROM sys.database_permissions
                WHERE class = 1
            """,

            "role_grants": """
                SELECT
                    member_principal.name AS grantee,
                    role_principal.name AS granted_role,
                    'N/A' AS admin_option
                FROM sys.database_role_members drm
                JOIN sys.database_principals role_principal
                    ON drm.role_principal_id = role_principal.principal_id
                JOIN sys.database_principals member_principal
                    ON drm.member_principal_id = member_principal.principal_id
            """
        }

        return self._execute_queries(connection, queries)

    # ---------------------------------------------------------
    # Query execution
    # ---------------------------------------------------------

    @staticmethod
    def _execute_queries(connection, queries):

        results = {}

        for category, query in queries.items():

            try:
                result = connection.execute(text(query))

                results[category] = [
                    dict(row)
                    for row in result.mappings().all()
                ]

            except SQLAlchemyError as exc:

                raise PrivilegeAuditError(
                    f"Unable to retrieve {category}: {exc}"
                ) from exc

        return results

    def _collect_privileges(self, engine, db_type):

        collectors = {
            "oracle": self._get_oracle_privileges,
            "postgresql": self._get_postgresql_privileges,
            "mysql": self._get_mysql_privileges,
            "mssql": self._get_mssql_privileges,
            "sqlserver": self._get_mssql_privileges
        }

        collector = collectors[db_type]

        try:
            with engine.connect() as connection:
                return collector(connection)

        except SQLAlchemyError as exc:

            raise PrivilegeAuditError(
                f"Privilege collection failed for {db_type}: {exc}"
            ) from exc

    # ---------------------------------------------------------
    # Normalization
    # ---------------------------------------------------------

    @staticmethod
    def _normalize(value):

        if value is None:
            return ""

        return str(value).strip().upper()

    @classmethod
    def _normalize_users(cls, records):

        return {
            cls._normalize(row.get("username"))
            for row in records
            if row.get("username") is not None
        }

    @classmethod
    def _normalize_system_privileges(cls, records):

        normalized = set()

        for row in records:

            grantee = cls._normalize(row.get("grantee"))
            privilege = cls._normalize(row.get("privilege"))

            if not grantee or not privilege:
                continue

            normalized.add((grantee, privilege))

        return normalized

    @classmethod
    def _normalize_object_privileges(cls, records):

        normalized = set()

        for row in records:

            item = (
                cls._normalize(row.get("grantee")),
                cls._normalize(row.get("owner")),
                cls._normalize(row.get("table_name")),
                cls._normalize(row.get("privilege"))
            )

            if all(item):
                normalized.add(item)

        return normalized

    @classmethod
    def _normalize_role_grants(cls, records):

        normalized = set()

        for row in records:

            grantee = cls._normalize(row.get("grantee"))
            granted_role = cls._normalize(
                row.get("granted_role")
            )

            if grantee and granted_role:
                normalized.add((grantee, granted_role))

        return normalized

    # ---------------------------------------------------------
    # Comparison
    # ---------------------------------------------------------

    @staticmethod
    def _compare_sets(source_items, target_items):

        return {
            "missing_in_target": sorted(
                source_items - target_items
            ),
            "extra_in_target": sorted(
                target_items - source_items
            ),
            "matching": len(source_items & target_items)
        }

    def run_audit(self):

        source = self._collect_privileges(
            self.source_engine,
            self.source_db_type
        )

        target = self._collect_privileges(
            self.target_engine,
            self.target_db_type
        )

        source_users = self._normalize_users(
            source["users"]
        )

        target_users = self._normalize_users(
            target["users"]
        )

        source_system = self._normalize_system_privileges(
            source["system_privileges"]
        )

        target_system = self._normalize_system_privileges(
            target["system_privileges"]
        )

        source_objects = self._normalize_object_privileges(
            source["object_privileges"]
        )

        target_objects = self._normalize_object_privileges(
            target["object_privileges"]
        )

        source_roles = self._normalize_role_grants(
            source["role_grants"]
        )

        target_roles = self._normalize_role_grants(
            target["role_grants"]
        )

        results = {
            "users": self._compare_sets(
                source_users,
                target_users
            ),

            "system_privileges": self._compare_sets(
                source_system,
                target_system
            ),

            "object_privileges": self._compare_sets(
                source_objects,
                target_objects
            ),

            "role_grants": self._compare_sets(
                source_roles,
                target_roles
            )
        }

        results["summary"] = self._generate_summary(results)

        return results

    @staticmethod
    def _generate_summary(results):

        summary = {
            "missing_users": len(
                results["users"]["missing_in_target"]
            ),

            "extra_users": len(
                results["users"]["extra_in_target"]
            ),

            "missing_system_privileges": len(
                results["system_privileges"]["missing_in_target"]
            ),

            "extra_system_privileges": len(
                results["system_privileges"]["extra_in_target"]
            ),

            "missing_object_privileges": len(
                results["object_privileges"]["missing_in_target"]
            ),

            "extra_object_privileges": len(
                results["object_privileges"]["extra_in_target"]
            ),

            "missing_role_grants": len(
                results["role_grants"]["missing_in_target"]
            ),

            "extra_role_grants": len(
                results["role_grants"]["extra_in_target"]
            )
        }

        total_missing = (
            summary["missing_users"]
            + summary["missing_system_privileges"]
            + summary["missing_object_privileges"]
            + summary["missing_role_grants"]
        )

        summary["status"] = (
            "CRITICAL" if total_missing else "PASS"
        )

        return summary
