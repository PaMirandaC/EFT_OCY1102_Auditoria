pipeline {
    agent any

    environment {
        IMAGE_VULN   = "appsegura:vulnerable"
        IMAGE_SECURE = "appsegura:secure-ci"
        BANDIT_BIN   = "/opt/security-venv/bin/bandit"
        AUDIT_BIN    = "/opt/security-venv/bin/pip-audit"
    }

    stages {

        stage('Checkout') {
            steps {
                checkout scm
            }
        }

        stage('SAST - Bandit') {
            steps {
                sh "${BANDIT_BIN} -r . -f html -o bandit_pipeline.html || true"
            }
        }

        stage('Auditoría de dependencias') {
            steps {
                sh "${AUDIT_BIN} -r requirements.txt || true"
            }
        }

        stage('Build imagen segura') {
            steps {
                sh """
                    docker build -f Dockerfile.secure \
                        --build-arg ADMIN_PASSWORD=ClaveSegura#2026 \
                        --build-arg USER_PASSWORD=OtraClave#2026 \
                        -t ${IMAGE_SECURE} .
                """
            }
        }

        stage('Deploy temporal para pruebas') {
            steps {
                sh """
                    docker rm -f appsegura_ci || true
                    docker run -d --name appsegura_ci \
                        -p 5002:5000 \
                        -e FLASK_SECRET_KEY=\$(openssl rand -hex 32) \
                        -e FLASK_DEBUG=False \
                        ${IMAGE_SECURE}
                    sleep 5
                """
            }
        }

        stage('DAST - ZAP baseline') {
            steps {
                sh """
                    HOST_WORKSPACE=/var/lib/docker/volumes/jenkins_home/_data/workspace/\$(basename \$(pwd))
                    chmod -R 777 .
                    docker run --rm \
                        -v \${HOST_WORKSPACE}:/zap/wrk:rw \
                        ghcr.io/zaproxy/zaproxy:stable \
                        zap-baseline.py -t http://host.docker.internal:5002 -r zap_pipeline.html || true
                """
            }
        }

        stage('Limpieza') {
            steps {
                sh "docker rm -f appsegura_ci || true"
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: '*.html', allowEmptyArchive: true
        }
        success {
            echo 'Pipeline completado: revisa bandit_pipeline.html y zap_pipeline.html'
        }
    }
}