# API Deployment

## From source

1. Copy the code from the [`orto_api` folder](https://github.com/jarokchinavi/ortocheck/tree/main/orto_api)

2. Install dependencies (preferably in a virtual environment)
```bash
python -m pip install ".[cpu]"
python -m pip install ".[gpu]" # If you have a GPU
```

3. Alternatively, you can use Makefile:
```bash
make install
```

!!! warning

    In a source checkout today, `python -m pip install ".[cpu]"` in the `orto_api` folder stops
    with "`project.name` must be pep508-identifier" (the project name in `pyproject.toml`
    contains a space). The [setup guide](../get_started/setup_guide.md) installs Orto from
    the source folder and the web service's parts by hand instead.

### Using uvicorn

Run the API locally (from the `orto_api` folder):

```bash
make run-uvicorn
```

Or with uvicorn directly. The config file is named by the `CONFIG_FILE` environment variable
(default `./config/scanners.yml`), and the admin token by `AUTH_TOKEN`:

```bash
export AUTH_TOKEN="<long-random-secret>"
uvicorn app.app:create_app --factory --host 127.0.0.1 --port 8000
```

For all the steps from an empty server to the first decision, see the
[setup guide](../get_started/setup_guide.md).

### Using gunicorn

In case you want to use `gunicorn` to run the API, you can use the following command:

```bash
CONFIG_FILE=./config/scanners.yml gunicorn --workers 1 --preload --worker-class uvicorn.workers.UvicornWorker 'app.app:create_app()'
```

It will preload models in the shared memory among workers, which can be useful for performance.

## From Docker

Build the Docker image with the following command (there is no published image yet):

```bash
make build-docker-multi
make build-docker-cuda-multi # If you have a GPU
```

Now, you can run the Docker container:

```bash
docker run -d -p 8000:8000 -e LOG_LEVEL='DEBUG' -e AUTH_TOKEN='my-token' orto-api:latest
```

This will start the API on port 8000. You can now check that it runs at `http://localhost:8000/healthz` (it answers `{"status":"alive"}`).

If you want to use a custom configuration, you can mount a volume to `/home/user/app/config`:

```bash
docker run -d -p 8000:8000 -e APP_WORKERS=1 -e AUTH_TOKEN='my-token' -e LOG_LEVEL='DEBUG' -v ./entrypoint.sh:/home/user/app/entrypoint.sh -v ./config/scanners.yml:/home/user/app/config/scanners.yml orto-api:latest
```

!!! warning

    We recommend at least 16GB of RAM allocated to Docker. We are working on optimizing the memory usage when the container starts.

## Troubleshooting

### Out-of-memory error

If you get an out-of-memory error, you can change the `config/scanners.yml` file to use less scanners.
Alternatively, you can enable `low_cpu_mem_usage` in scanners that rely on HuggingFace models.

### Failed HTTP probe

If you get a failed HTTP probe, it might be because the API is still starting. You can increase the `initialDelaySeconds` in the Kubernetes deployment.

Alternatively, you can configure `lazy_load` in the YAML config file to load models only on the first request.
