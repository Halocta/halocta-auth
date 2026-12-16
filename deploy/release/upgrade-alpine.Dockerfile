ARG BASE
FROM ${BASE}
ARG PACKAGES
RUN apk add --no-cache --upgrade $PACKAGES
