# API

Orto can be deployed as an API. We rely on [FastAPI](https://fastapi.tiangolo.com/) and [Uvicorn](https://www.uvicorn.org/) to serve the API.

## Configuration

All configurations are stored in `config/scanners.yml`. It supports configuring via environment variables.

!!! note

    Scanners will be executed in the order of configuration.

### Default environment variables

- `LOG_LEVEL` (text): Log level (`DEBUG`, `INFO`, ...). Default is `INFO`.
- `SCAN_FAIL_FAST` (bool): Stop scanning after the first failed check. Default is `False`.
- `SCAN_PROMPT_TIMEOUT` (int): Time in seconds after which a prompt scan will timeout. Default is 30 seconds.
- `SCAN_OUTPUT_TIMEOUT` (int): Time in seconds after which an output scan will timeout. Default is 30 seconds.
- `ORTO_PORT` (int): Port on this computer that docker compose publishes the API on (and the desktop app's first port to try). Default is `8000`.

### Best practices

1. Enable `SCAN_FAIL_FAST` to avoid unnecessary scans.
2. Authentication is mandatory: the server refuses to start without `AUTH_TOKEN` (or a configured `auth` section). To opt out on purpose (not recommended) use `auth: {insecure_disable: true}` or `ORTO_INSECURE_NO_AUTH=1`; a loud warning is logged. Enable rate limiting too.
3. Logs hide prompt/output text by default (only length and hash). Set `ORTO_LOG_CONTENT=1` to log full text (private data!).
4. Enable lazy loading of models to avoid failed HTTP probes.
5. Enable load of models from a directory to avoid downloading models each time the container starts.

### Load models from a directory

It's possible to load models from a local directory.
You can set `model_path` in each supported scanner with the folder to the ONNX version of the model.

This way, the models won't be downloaded each time the container starts.

[Relevant notebook](../tutorials/notebooks/local_models.ipynb)

### Lazy loading

You can enable `lazy_load` in the YAML config file to load models only on the first request instead of the API start.
That way, you can avoid failed HTTP probes due to the long model loading time.

## Observability

There are built-in environment variables to configure observability:

- [FastAPI Instrumentation](https://opentelemetry-python-contrib.readthedocs.io/en/latest/instrumentation/fastapi/fastapi.html)
- [OpenTelemetry](https://opentelemetry.io/)

### Logging

Logs are written to `stdout` in a structured format, which can be easily parsed by log management systems.

### Metrics

The following exporters are available for metrics:

- **Console (console)**: Logs metrics to `stdout`.
- **Prometheus (prometheus)**: Exposes metrics on the `/metrics` endpoint. The page is off by default: set `metrics.expose: true` (`METRICS_EXPOSE=true`) to turn it on. It then needs the admin bearer token.
- **OpenTelemetry (otel_http)**: Sends metrics to an OpenTelemetry collector via HTTP endpoint.

### Tracing

The following exporters are available for tracing:

- **Off (none)**: the default. No traces are written.
- **Console (console)**: Logs traces to `stdout` (very large: about 4 MB in 18 minutes; set `TRACING_EXPORTER=console` only to debug)
- **OpenTelemetry (otel_http)**: Sends traces to an OpenTelemetry collector via HTTP endpoint.
- **AWS X-Ray (xray)**: Sends traces to OpenTelemetry collector in the AWS X-Ray format.
