from .base import BaseModule, Finding, AssessmentSession
from .asm import ASMModule
from .web_vapt import WebVAPTModule
from .api_vapt import APIVAPTModule
from .mobile_vapt import MobileVAPTModule
from .network_vapt import NetworkVAPTModule
from .cloud_security import CloudSecurityModule
from .ad_assessment import ADAssessmentModule
from .social_engineering import SocialEngineeringModule
from .cvss import CVSSResult, calculate as cvss_calculate, score_all_findings
from .tool_chaining import run_chaining_loop, ChainResult
from .phase_chat import PhaseChat
from .attack_chain import build_attack_chain, AttackChain, chain_to_dict
from .nuclei_gen import NucleiGenerator
from .autopilot import Autopilot, AutopilotResult
from .exploit_writer import ExploitWriter, ExploitResult

MODULE_REGISTRY = {
    "asm": ASMModule,
    "web_vapt": WebVAPTModule,
    "api_vapt": APIVAPTModule,
    "mobile_vapt": MobileVAPTModule,
    "network_vapt": NetworkVAPTModule,
    "cloud_security": CloudSecurityModule,
    "ad_assessment": ADAssessmentModule,
    "social_engineering": SocialEngineeringModule,
}
