# infra/

Terraform and LocalStack for the prototype. Nothing here touches real AWS.

## LocalStack

Pinned image `localstack/localstack:4.14.0`, published on `127.0.0.1:4566` only (see the comment in
`docker-compose.yml` for why not a newer tag).

    docker compose -f infra/docker-compose.yml up -d        # when the compose plugin is installed
    # equivalent, observed to work on the dev machine (WSL2) where compose is missing:
    docker run -d --name intentguard-localstack -p 127.0.0.1:4566:4566 -e SERVICES=ec2,s3,iam,sts localstack/localstack:4.14.0
    curl http://localhost:4566/_localstack/health
