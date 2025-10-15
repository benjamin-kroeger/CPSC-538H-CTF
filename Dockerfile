FROM jas9reet/heartbleed:latest

RUN apt-get update && apt-get install -y libapache2-mod-lua && a2enmod lua


WORKDIR /var/www
RUN rm -f *
COPY ./server_code/. .

WORKDIR /

