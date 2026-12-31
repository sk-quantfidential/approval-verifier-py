# Container image for local and Dev runs (epic-CCR-0023 dev-deploy-acceptance). Settings come from environment
# variables at run time; nothing secret is baked into the image.
FROM python:3.14-slim AS build
RUN pip install --no-cache-dir "uv>=0.9,<0.10"
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/app/.venv
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

FROM python:3.14-slim
RUN useradd --system --uid 10001 --home-dir /var/lib/app --create-home app \
    && install -d -o app -g app /var/lib/app/data
COPY --from=build /app/.venv /app/.venv
ENV PATH=/app/.venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /var/lib/app
USER app
ENV AV_HOST=0.0.0.0
EXPOSE 8300
CMD ["approval-verifier", "serve"]
