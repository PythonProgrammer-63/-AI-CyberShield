"""Manual dependency container wiring ALL AI CyberShield modules (Phases 1-6)."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

from ai_engine.ai_assistant import PrivateCyberAssistant
from ai_engine.phishing_detection import PhishingDetector
from ai_engine.threat_detection import ThreatDetectionEngine
from automation.alert_manager import AlertManager
from automation.scheduler import SecurityScheduler
from backend.authentication.auth_service import AuthService
from backend.authentication.password_hasher import PasswordHasher
from backend.database.connection import DatabaseManager
from backend.database.module_repository import ModuleDataRepository
from backend.database.repositories import (
    AuditLogRepository,
    SessionRepository,
    SettingsRepository,
    UserRepository,
)
from backend.services.audit_service import AuditService
from backend.services.dashboard_service import DashboardService
from backend.services.settings_service import SettingsService
from config.settings import AppConfig, load_config
from privacy.encryption import EncryptionManager
from privacy.secure_storage import SecureVault
from reports.report_generator import ReportGenerator
from security_modules.attack_investigator import AttackInvestigator
from security_modules.network_monitor import NetworkMonitor
from security_modules.privacy_auditor import PrivacyAuditor
from security_modules.vulnerability_scanner import VulnerabilityScanner


def configure_logging(config: AppConfig) -> None:
    handlers: list[logging.Handler] = [logging.StreamHandler()]
    try:
        config.ensure_directories()
        handlers.append(logging.FileHandler(config.log_file_path, encoding="utf-8"))
    except OSError:
        pass
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=handlers,
        force=True,
    )


@dataclass
class AppContext:
    config: AppConfig
    db: DatabaseManager
    hasher: PasswordHasher
    users: UserRepository
    sessions: SessionRepository
    settings_repo: SettingsRepository
    audit_repo: AuditLogRepository
    module_repo: ModuleDataRepository
    audit: AuditService
    auth: AuthService
    settings: SettingsService
    dashboard: DashboardService
    crypto: EncryptionManager
    vault: SecureVault
    network: NetworkMonitor
    vulnerabilities: VulnerabilityScanner
    privacy: PrivacyAuditor
    investigator: AttackInvestigator
    threats: ThreatDetectionEngine
    phishing: PhishingDetector
    assistant: PrivateCyberAssistant
    alerts: AlertManager
    scheduler: SecurityScheduler
    reports: ReportGenerator

    def close(self) -> None:
        self.db.close()


def create_app_context(
    db_path_override: Path | str | None = None,
    config_override: AppConfig | None = None,
) -> AppContext:
    config = config_override or load_config(db_path_override=db_path_override)
    if str(config.db_path) != ":memory:":
        config.ensure_directories()

    db = DatabaseManager(config.db_path)
    hasher = PasswordHasher(scrypt_n=config.scrypt_n, scrypt_r=config.scrypt_r, scrypt_p=config.scrypt_p)
    users = UserRepository(db)
    sessions = SessionRepository(db)
    settings_repo = SettingsRepository(db)
    audit_repo = AuditLogRepository(db)
    module_repo = ModuleDataRepository(db)

    audit = AuditService(audit_repo)
    auth = AuthService(config, users, sessions, settings_repo, hasher, audit)
    settings = SettingsService(settings_repo, audit)
    dashboard = DashboardService(db, sessions, audit, hasher, module_repo)

    crypto = EncryptionManager()
    vault = SecureVault(module_repo, crypto)
    network = NetworkMonitor(module_repo)
    vulnerabilities = VulnerabilityScanner(module_repo)
    privacy = PrivacyAuditor(module_repo)
    investigator = AttackInvestigator(module_repo)
    threats = ThreatDetectionEngine(module_repo)
    phishing = PhishingDetector(module_repo)
    assistant = PrivateCyberAssistant(module_repo, local_llm_path=config.local_llm_model_path)
    alerts = AlertManager(module_repo)
    scheduler = SecurityScheduler(module_repo, alerts)
    reports = ReportGenerator(module_repo, config.reports_dir)

    return AppContext(
        config=config,
        db=db,
        hasher=hasher,
        users=users,
        sessions=sessions,
        settings_repo=settings_repo,
        audit_repo=audit_repo,
        module_repo=module_repo,
        audit=audit,
        auth=auth,
        settings=settings,
        dashboard=dashboard,
        crypto=crypto,
        vault=vault,
        network=network,
        vulnerabilities=vulnerabilities,
        privacy=privacy,
        investigator=investigator,
        threats=threats,
        phishing=phishing,
        assistant=assistant,
        alerts=alerts,
        scheduler=scheduler,
        reports=reports,
    )
