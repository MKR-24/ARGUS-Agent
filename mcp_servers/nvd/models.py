from pydantic import BaseModel, Field


class CVEDetail(BaseModel):
    cve_id: str
    description: str
    cvss_score: float | None = None
    cvss_version: str | None = None  # eg: "3.1"
    cvss_vector: str | None = None
    epss_score: float | None = None  # probability of exploit in 30 days
    epss_percentile: float | None = None
    published: str | None = None
    references: list[str] = Field(default_factory=list)
