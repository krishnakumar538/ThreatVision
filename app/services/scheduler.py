"""APScheduler background jobs: hourly news refresh, NVD sync, CISA KEV sync, daily snapshots."""
from __future__ import annotations

from apscheduler.schedulers.background import BackgroundScheduler
from flask import Flask

from app.extensions import socketio
from app.services.intel.feeds import sync_cisa_kev, sync_nvd_recent, sync_rss_news_sources
from app.services.stats import write_daily_snapshot

_scheduler: BackgroundScheduler | None = None


def init_scheduler(app: Flask) -> BackgroundScheduler | None:
    global _scheduler
    if not app.config.get("SCHEDULER_ENABLED"):
        return None
    if _scheduler and _scheduler.running:
        return _scheduler

    sched = BackgroundScheduler(daemon=True, timezone="UTC")

    def _news_job():
        with app.app_context():
            res = sync_rss_news_sources()
            if res.get("total_inserted", 0) > 0:
                try:
                    socketio.emit("new_article", {"inserted": res["total_inserted"], "sources": res.get("sources", [])})
                except Exception:
                    pass

    def _nvd_job():
        with app.app_context():
            sync_nvd_recent()

    def _kev_job():
        with app.app_context():
            sync_cisa_kev()

    def _snapshot_job():
        with app.app_context():
            write_daily_snapshot(include_demo=False)
            write_daily_snapshot(include_demo=True)

    sched.add_job(_news_job, "interval", minutes=int(app.config.get("NEWS_SYNC_INTERVAL_MINUTES", 60)), id="sync_news", replace_existing=True)
    sched.add_job(_nvd_job, "interval", minutes=int(app.config.get("NVD_SYNC_INTERVAL_MINUTES", 60)), id="sync_nvd", replace_existing=True)
    sched.add_job(_kev_job, "interval", minutes=int(app.config.get("KEV_SYNC_INTERVAL_MINUTES", 1440)), id="sync_kev", replace_existing=True)
    sched.add_job(_snapshot_job, "cron", hour=0, minute=15, id="daily_snapshot", replace_existing=True)
    sched.start()
    _scheduler = sched
    app.logger.info("APScheduler started (news=%sm, nvd=%sm, kev=%sm).", app.config.get("NEWS_SYNC_INTERVAL_MINUTES", 60), app.config.get("NVD_SYNC_INTERVAL_MINUTES", 60), app.config.get("KEV_SYNC_INTERVAL_MINUTES", 1440))
    return sched
