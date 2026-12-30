FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400
WORKDIR /app
COPY packages/agent-sealgate-verify/agent.js packages/agent-sealgate-verify/files.js packages/agent-sealgate-verify/signer.js ./
RUN mkdir /log && chown node:node /log
USER node
CMD ["node", "signer.js", "/config/signer.json"]
