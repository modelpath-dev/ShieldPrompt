"""Supported PII entity types and their categories."""

from enum import Enum


class EntityType(str, Enum):
    # Regex-detected (deterministic)
    EMAIL_ADDRESS = "EMAIL_ADDRESS"
    PHONE_NUMBER = "PHONE_NUMBER"
    CREDIT_CARD = "CREDIT_CARD"
    SSN = "SSN"
    PAN = "PAN"
    AADHAAR = "AADHAAR"
    GSTIN = "GSTIN"
    CPF = "CPF"
    UK_NI_NUMBER = "UK_NI_NUMBER"
    IP_ADDRESS = "IP_ADDRESS"
    IBAN = "IBAN"
    DATE_OF_BIRTH = "DATE_OF_BIRTH"
    URL = "URL"
    AWS_KEY = "AWS_KEY"
    API_KEY = "API_KEY"
    JWT = "JWT"
    PRIVATE_KEY = "PRIVATE_KEY"
    URL_CREDENTIALS = "URL_CREDENTIALS"

    # NER-detected (contextual)
    PERSON = "PERSON"
    ORGANIZATION = "ORGANIZATION"
    LOCATION = "LOCATION"
    DATE = "DATE"
    MONEY = "MONEY"


REGEX_ENTITIES = {
    EntityType.EMAIL_ADDRESS,
    EntityType.PHONE_NUMBER,
    EntityType.CREDIT_CARD,
    EntityType.SSN,
    EntityType.PAN,
    EntityType.AADHAAR,
    EntityType.GSTIN,
    EntityType.CPF,
    EntityType.UK_NI_NUMBER,
    EntityType.IP_ADDRESS,
    EntityType.IBAN,
    EntityType.DATE_OF_BIRTH,
    EntityType.MONEY,
    EntityType.URL,
    EntityType.AWS_KEY,
    EntityType.API_KEY,
    EntityType.JWT,
    EntityType.PRIVATE_KEY,
    EntityType.URL_CREDENTIALS,
}

NER_ENTITIES = {
    EntityType.PERSON,
    EntityType.ORGANIZATION,
    EntityType.LOCATION,
    EntityType.DATE,
}

ALL_ENTITIES = REGEX_ENTITIES | NER_ENTITIES

DEFAULT_ENTITIES = {
    EntityType.EMAIL_ADDRESS,
    EntityType.PHONE_NUMBER,
    EntityType.CREDIT_CARD,
    EntityType.SSN,
    EntityType.PAN,
    EntityType.AADHAAR,
    EntityType.GSTIN,
    EntityType.CPF,
    EntityType.UK_NI_NUMBER,
    EntityType.IP_ADDRESS,
    EntityType.AWS_KEY,
    EntityType.API_KEY,
    EntityType.JWT,
    EntityType.PRIVATE_KEY,
    EntityType.URL_CREDENTIALS,
    EntityType.PERSON,
    EntityType.ORGANIZATION,
    EntityType.LOCATION,
}

