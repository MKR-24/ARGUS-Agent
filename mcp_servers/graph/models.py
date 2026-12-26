from pydantic import BaseModel


class AttackPath(BaseModel):
    path: list[str]
    hop_count: int
    reachable_from_internet: bool


class Component(BaseModel):
    """Installed software. Products are NVD names, such as "apache:log4j"."""

    name: str
    version: str
    products: list[str]


class ServiceInfo(BaseModel):
    id: str
    name: str
    type: str
    version: str | None = None
    language: str | None = None
    owner: str | None = None
    criticality: str | None = None  # "high", "medium" or "low"
    components: list[Component] = []
