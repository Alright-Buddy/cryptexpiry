#!/bin/sh
openssl genrsa -out server.key 1024 # @expect PQ301
ssh-keygen -t rsa -b 1024 -f deploy_key # @expect PQ001 PQ301
openssl dhparam -out dh.pem 2048 # @expect PQ005
keytool -genkeypair -keyalg RSA -keysize 1024 -alias app # @expect PQ001 PQ301
openssl genrsa -out key1024.pem 4096 # @expect
