.PHONY: install test lint eval eval-quick studio-ui studio sentry-demo sentry-bench sentry-image

install:
	pip install -e ".[dev,studio,eval,sentry]"

test:
	pytest --cov --cov-report=term

lint:
	ruff check . && ruff format --check . && mypy

# Regenerates the synthetic dataset and every number in eval/RESULTS.md.
eval:
	python -m eval.generate && python -m eval.run && python -m eval.ocr_eval

eval-quick:
	python -m eval.generate --quick --out /tmp/phi-guard-eval && python -m eval.run --quick

studio-ui:
	cd studio-ui && npm ci && npm run build

studio:
	phi-guard-studio

# phi-guard Sentry: synthetic demo (https://127.0.0.1:8443, password demo-password-123), speed test, container.
sentry-demo:
	python deploy/sentry/demo.py /tmp/phi-guard-sentry-demo

sentry-bench:
	python -m eval.sentry_bench

sentry-image:
	docker build -f deploy/sentry/Dockerfile -t phi-guard-sentry .
