"""HERMES — le scanner de sécurité qui audite le cœur 5G.

Principe : le scanner se comporte comme un attaquant. Il ne lit JAMAIS la
configuration de sécurité de la cible ; il déduit chaque faille du COMPORTEMENT
observable (une requête interdite qui réussit = une faille).
"""
