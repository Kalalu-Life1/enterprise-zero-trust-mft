FROM drakkan/sftpgo:v2.7-alpine

USER root
RUN apk add --no-cache bash gnupg util-linux coreutils
USER 1000:1000
