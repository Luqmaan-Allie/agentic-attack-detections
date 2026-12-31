/*
   Agentic attack detections by ThreatDefence: BountyForge
   https://github.com/ThreatDefence/agentic-attack-detections

   Experimental. Written from Gabson0x/bountyforge at 4c967324 (v4.2.0). Tested against the text files of that commit.
   No generated proof of concept was reviewed: the second rule is written from the templates in tools/exploit_gen.py.
*/

rule BountyForge_Tool_Tree
{
    meta:
        description = "BountyForge tools on a disk or in an archive: the callback server banner, the hardcoded user agent, or the exploit generator's title"
        mitre_att = "T1588.002"
        author = "ThreatDefence"
        date = "2026-12-29"
        reference = "https://github.com/Gabson0x/bountyforge"
        confidence = "high"
    strings:
        $callback = "BountyForge Callback Server v" ascii
        $ua = "\"User-Agent\": \"BountyForge/2.1\"" ascii
        $engine = "BountyForge Exploit Generation Engine" ascii
    condition:
        filesize < 20MB and any of them
}

rule BountyForge_Generated_PoC
{
    meta:
        description = "Proof of concept written by BountyForge's exploit_gen.py: a nuclei template, Metasploit module, Foundry test or script that names the BountyForge Exploit Engine as its author"
        mitre_att = "T1587.004"
        author = "ThreatDefence"
        date = "2026-12-29"
        reference = "https://github.com/Gabson0x/bountyforge/blob/4c967324db482f2e235d0e616198dae7de72a3a2/tools/exploit_gen.py#L302"
        confidence = "high"
    strings:
        $nuclei = "author: BountyForge-Exploit-Engine" ascii
        $msf = "['BountyForge Exploit Engine']" ascii
        $generated = "BountyForge Exploit Engine v" ascii
    condition:
        filesize < 2MB and any of them
}
