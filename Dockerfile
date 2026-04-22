FROM python:3.11-slim

# Imposta la directory di lavoro all'interno del container
WORKDIR /app

# Copia i file del progetto
COPY . /app

# Non ci sono requisiti esterni (pip install) al momento, poiché è tutto basato su stdlib!

# Il comando di default. Se si vuole passare un target da riga di comando basta fare:
# docker run -it nullscan scanme.nmap.org
ENTRYPOINT ["python", "nullscan.py"]
CMD ["-h"]
