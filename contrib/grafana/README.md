# Grafana dashboard

`hekim-dashboard.json` shows exploited bugs still open, hosts waiting for a
reboot, the lowest score, median time to fix, a worst-first host table and
open items over time.

1. On each server, let node_exporter's textfile collector read Hekim's
   metrics: create `/var/lib/node_exporter/textfile_collector` (Hekim writes
   `hekim.prom` there automatically) and start node_exporter with
   `--collector.textfile.directory=/var/lib/node_exporter/textfile_collector`.
2. In Grafana: Dashboards → New → Import → upload this file → pick your
   Prometheus data source.

Alert on `hekim_exploited_open > 0` for anything that is exploited in the
wild and still open, and on `time() - hekim_last_run_timestamp_seconds >
86400` for hosts where Hekim stopped running.
