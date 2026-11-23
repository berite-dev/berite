

# Berite (appended to artemis/reporting/modules/vcs/reporter.py): never download or open the target's .svn/wc.db.
# Upstream reads it with SQLite (FTS5 compiled in, views run) in run.py's process, which also runs the proxy. Without
# svn in the image, upstream ends in this same report; only its ..._with_credentials variant is lost.
def _berite_svn(task_result: Dict[str, Any], language: Language) -> List[Report]:
    return [
        Report(
            top_level_target=get_top_level_target(task_result),
            target=urllib.parse.urljoin(get_target_url(task_result), ".svn/wc.db"),
            report_type=VCSReporter.EXPOSED_VERSION_CONTROL_FOLDER,
            timestamp=task_result["created_at"],
        )
    ]


VCSReporter._create_reports_svn = staticmethod(_berite_svn)  # type: ignore[method-assign]
