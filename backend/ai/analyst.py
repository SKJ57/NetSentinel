import os
from datetime import datetime
from backend.models import Incident, AIAnalysisResponse
from backend.config import settings

class AIAnalyst:
    def __init__(self):
        self.provider = settings.AI_PROVIDER
        self.api_key = settings.AI_API_KEY
        
    async def analyze_incident(self, incident: Incident) -> AIAnalysisResponse:
        if not self.api_key:
            analysis_text = f"AI analysis unavailable. Configure AI_API_KEY in .env to enable AI-powered incident analysis. Provider: {self.provider}"
            return AIAnalysisResponse(
                incident_id=incident.incident_id,
                analysis=analysis_text,
                confidence_note="This analysis is AI-generated based on structured incident data. All conclusions should be verified by a human analyst.",
                generated_at=datetime.utcnow(),
                model_used="None"
            )

        prompt = self._build_prompt(incident)
        analysis_text = ""
        model_used = ""
        
        try:
            if self.provider == "openai":
                import openai
                client = openai.OpenAI(api_key=self.api_key)
                response = client.chat.completions.create(
                    model=settings.AI_MODEL,
                    messages=[
                        {"role": "system", "content": "You are a cybersecurity SOC analyst AI assistant for the NetSentinel platform. Analyze the following network security incident based ONLY on the provided data. Do NOT invent IP addresses, timestamps, malware names, or evidence not present in the data."},
                        {"role": "user", "content": prompt}
                    ]
                )
                analysis_text = response.choices[0].message.content
                model_used = settings.AI_MODEL
            elif self.provider == "gemini":
                import google.generativeai as genai
                genai.configure(api_key=self.api_key)
                model = genai.GenerativeModel(settings.GEMINI_MODEL)
                response = model.generate_content(
                    "You are a cybersecurity SOC analyst AI assistant for the NetSentinel platform. Analyze the following network security incident based ONLY on the provided data. Do NOT invent IP addresses, timestamps, malware names, or evidence not present in the data.\n\n" + prompt
                )
                analysis_text = response.text
                model_used = settings.GEMINI_MODEL
            else:
                analysis_text = f"Unknown AI provider: {self.provider}"
                model_used = "Unknown"
        except ImportError as e:
            analysis_text = f"Error: required library for {self.provider} is not installed. {str(e)}"
            model_used = "Error"
        except Exception as e:
            analysis_text = f"An error occurred during AI analysis: {str(e)}"
            model_used = "Error"

        return AIAnalysisResponse(
            incident_id=incident.incident_id,
            analysis=analysis_text,
            confidence_note="This analysis is AI-generated based on structured incident data. All conclusions should be verified by a human analyst.",
            generated_at=datetime.utcnow(),
            model_used=model_used
        )
        
    def _build_prompt(self, incident: Incident) -> str:
        events_text = ""
        for e in incident.events:
            events_text += f"- Timestamp: {e.timestamp}, Detection: {e.detection}, Src: {e.source_ip}, Dst: {e.destination_ip}, Severity: {e.severity.value}, Confidence: {e.confidence}%, Desc: {e.description}, Evidence: {e.evidence}, Mitre: {e.mitre_technique}\n"
            
        mitre_text = ", ".join([f"{m['id']} ({m['technique']})" for m in incident.mitre_techniques])
        
        prompt = f"""
INCIDENT DATA:
- Incident ID: {incident.incident_id}
- Created: {incident.created_at}
- Severity: {incident.severity.value}
- Risk Score: {incident.risk_score}/100
- Affected Hosts: {', '.join(incident.affected_hosts)}
- Status: {incident.status.value}

SECURITY EVENTS:
{events_text}

MITRE ATT&CK TECHNIQUES:
{mitre_text}

Provide your analysis in this exact format:

## Executive Summary
[2-3 sentence summary of what happened]

## Technical Analysis
[Detailed analysis of why this behavior is suspicious]

## Evidence Assessment
[What observations support the conclusion]

## Attack Stage Assessment
[What stage of an attack this could represent]

## Recommended Investigation Steps
[What a SOC analyst should check next]

## Confidence & Limitations
[State uncertainty clearly. What can and cannot be determined from this data.]
"""
        return prompt
