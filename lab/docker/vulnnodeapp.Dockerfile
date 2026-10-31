# Lab-owned copy of the upstream recipe: COPY is a Docker instruction, not a
# shell command. Keep the source checkout intact so it can be pinned/updated.
FROM ubuntu:latest
RUN apt-get update && apt-get -y upgrade && apt-get install -y curl && curl -fsSL https://deb.nodesource.com/setup_18.x | bash - && apt-get install -y nodejs
ENV WORKDIR=/opt/vuln-node-app
WORKDIR ${WORKDIR}
COPY . .
RUN npm install --omit=dev --no-audit --no-fund
EXPOSE 3000
CMD ["npm", "start"]
