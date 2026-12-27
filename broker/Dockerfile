# ci-runner-pool broker: stdlib-only Python plus the Docker CLI + compose
# plugin (the broker drives `docker compose` for slot pairs over the host
# socket mount). Neither the GitHub App private key nor broker.json is
# copied into this image; both are bind-mounted read-only at runtime.
FROM docker:28-cli AS dockercli

FROM python:3.13-alpine
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=dockercli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
WORKDIR /app
COPY broker.py job_order.py slot.compose.template.yaml test_broker.py fake-fixture.json ./
RUN python3 -m py_compile broker.py job_order.py test_broker.py && docker --version && docker compose version
CMD ["python3", "broker.py", "--config", "/app/broker.json"]
