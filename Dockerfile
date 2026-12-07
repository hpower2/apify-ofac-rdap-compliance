FROM apify/actor-python:3.12

ENV PYTHONUNBUFFERED=1

COPY requirements.txt ./

RUN echo "Python version:" \
 && python --version \
 && echo "Pip version:" \
 && pip --version \
 && echo "Installing dependencies:" \
 && pip install --no-cache-dir -r requirements.txt

COPY . ./

RUN python3 -m compileall -q src/

CMD ["python3", "-u", "-m", "src"]
