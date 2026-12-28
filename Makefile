.PHONY: lint typecheck test sec sbom tf-check

lint:
	ruff check .

typecheck:
	mypy src

test:
	pytest -m "not security_redteam"

sec:
	gitleaks detect --source . --no-git || true
	semgrep scan --config auto --error || true

sbom:
	syft scan dir:. -o cyclonedx-json=/tmp/sbom.cdx.json
	grype sbom:/tmp/sbom.cdx.json -o json > /tmp/grype.json

tf-check:
	terraform -chdir=infra fmt -check
	terraform -chdir=infra validate
