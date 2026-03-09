# Entrypoint module for launching the local monitoring web application.
from azure_compliance_monitor.webapp import main

raise SystemExit(main())
