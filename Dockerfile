FROM scratch
COPY --chmod=0555 xray /xray
ENTRYPOINT ["/xray"]
CMD ["run", "-c", "/config.json"]
