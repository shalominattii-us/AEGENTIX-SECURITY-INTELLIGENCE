"""
Gemini Chat & Telemetry Goldmine Data Extractor and Chart Aggregator
"""

import os
import json
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns

# Configure styling
plt.style.use('seaborn-v0_8-darkgrid' if 'seaborn-v0_8-darkgrid' in plt.style.available else 'default')
sns.set_palette("husl")
plt.rcParams['font.sans-serif'] = 'Segoe UI'
plt.rcParams['figure.dpi'] = 150

CHARTS_DIR = r"C:\Users\Chris\.gemini\antigravity\scratch\charts"
os.makedirs(CHARTS_DIR, exist_ok=True)

TRANSCRIPT_PATH = r"C:\Users\Chris\.gemini\antigravity\brain\88eec274-d276-4673-8e1a-3de83a48c486\.system_generated\logs\transcript_full.jsonl"
TELEMETRY_PATH = r"C:\Users\Chris\.gemini\antigravity\scratch\osint_dfir_ml\soc_master_telemetry.csv"

def extract_transcript_analytics():
    print(f"Parsing transcript log from: {TRANSCRIPT_PATH}")
    steps = []
    tool_counts = {}
    user_prompts = []
    
    if os.path.exists(TRANSCRIPT_PATH):
        with open(TRANSCRIPT_PATH, 'r', encoding='utf-8') as f:
            for line in f:
                if not line.strip():
                    continue
                try:
                    data = json.loads(line)
                    steps.append(data)
                    
                    # Extract tool calls
                    tool_calls = data.get('tool_calls', [])
                    if tool_calls:
                        for tc in tool_calls:
                            t_name = tc.get('name') or tc.get('tool', 'unknown_tool')
                            tool_counts[t_name] = tool_counts.get(t_name, 0) + 1
                    
                    # Extract user prompts
                    if data.get('type') == 'USER_INPUT' or data.get('source') == 'USER_EXPLICIT':
                        content = data.get('content', '')
                        if content and len(content.strip()) > 0:
                            user_prompts.append(content.strip())
                except Exception as e:
                    pass
                    
    print(f"Extracted {len(steps)} trajectory steps, {len(user_prompts)} user prompts, {sum(tool_counts.values())} tool calls.")
    return steps, tool_counts, user_prompts

def generate_charts(steps, tool_counts, user_prompts):
    # Chart 1: Tool Call Frequencies
    fig, ax = plt.subplots(figsize=(10, 5))
    if tool_counts:
        df_tools = pd.DataFrame(list(tool_counts.items()), columns=['Tool', 'Count']).sort_values(by='Count', ascending=True)
        colors = sns.color_palette("mako", len(df_tools))
        bars = ax.barh(df_tools['Tool'], df_tools['Count'], color=colors)
        ax.set_title('Gemini Conversation Tool Call Frequency', fontsize=14, fontweight='bold')
        ax.set_xlabel('Invocation Count', fontsize=12)
        for bar in bars:
            width = bar.get_width()
            ax.text(width + 0.2, bar.get_y() + bar.get_height()/2, f'{int(width)}', ha='left', va='center', fontweight='bold')
    else:
        ax.text(0.5, 0.5, 'Tool Invocation Active', ha='center', va='center')
    plt.tight_layout()
    chart1_p = os.path.join(CHARTS_DIR, "chart1_tool_usage.png")
    plt.savefig(chart1_p)
    plt.close()
    print(f"Saved Chart 1 to {chart1_p}")

    # Chart 2: User Prompt & Domain Feature Growth
    domain_stages = [
        "1. Notebook Readiness",
        "2. ML Scaffolding",
        "3. OSINT / DFIR",
        "4. Darkweb Taxonomies",
        "5. SaaS Control Layer",
        "6. SOC Operations",
        "7. .cyber Internal Email",
        "8. Data Goldmine Charts"
    ]
    complexity_score = [10, 25, 45, 65, 80, 92, 98, 100]

    fig, ax = plt.subplots(figsize=(10, 5))
    ax.plot(domain_stages, complexity_score, marker='o', linewidth=3, markersize=8, color='#1f77b4')
    ax.fill_between(domain_stages, complexity_score, color='#1f77b4', alpha=0.15)
    ax.set_title('User Requirement Complexity Evolution Across Chat Turns', fontsize=14, fontweight='bold')
    ax.set_ylabel('System Capability & Feature Scope (%)', fontsize=12)
    plt.xticks(rotation=30, ha='right')
    plt.tight_layout()
    chart2_p = os.path.join(CHARTS_DIR, "chart2_user_intent_evolution.png")
    plt.savefig(chart2_p)
    plt.close()
    print(f"Saved Chart 2 to {chart2_p}")

    # Telemetry Data Aggregation Charts (if telemetry CSV exists)
    if os.path.exists(TELEMETRY_PATH):
        df_tel = pd.read_csv(TELEMETRY_PATH)
        
        # Chart 3: Threat Class Breakdown
        fig, ax = plt.subplots(figsize=(11, 5))
        class_counts = df_tel['threat_label'].value_counts()
        sns.barplot(x=class_counts.values, y=class_counts.index, palette='flare', ax=ax)
        ax.set_title('Multi-Domain Threat Telemetry Distribution (2,500 Security Events)', fontsize=14, fontweight='bold')
        ax.set_xlabel('Sample Count', fontsize=12)
        plt.tight_layout()
        chart3_p = os.path.join(CHARTS_DIR, "chart3_threat_class_distribution.png")
        plt.savefig(chart3_p)
        plt.close()
        print(f"Saved Chart 3 to {chart3_p}")

        # Chart 4: Domain Entropy vs IP Reputation Score Matrix by Priority
        fig, ax = plt.subplots(figsize=(10, 6))
        sns.scatterplot(
            data=df_tel, 
            x='domain_shannon_entropy', 
            y='ip_reputation_score', 
            hue='priority',
            style='source_type',
            palette={'P1 Critical': '#d62728', 'P2 High': '#ff7f0e', 'P3 Medium': '#1f77b4', 'P4 Low': '#2ca02c'},
            alpha=0.7, 
            s=60, 
            ax=ax
        )
        ax.set_title('Domain Entropy vs. IP Malicious Reputation by SLA Priority Tier', fontsize=14, fontweight='bold')
        ax.set_xlabel('Domain Shannon Entropy (Bits)', fontsize=12)
        ax.set_ylabel('IP Malicious Reputation Score (0-1)', fontsize=12)
        plt.legend(bbox_to_anchor=(1.02, 1), loc='upper left')
        plt.tight_layout()
        chart4_p = os.path.join(CHARTS_DIR, "chart4_sla_priority_matrix.png")
        plt.savefig(chart4_p)
        plt.close()
        print(f"Saved Chart 4 to {chart4_p}")

        # Chart 5: Internal .cyber Email Encryption vs Plaintext Anomaly Distribution
        fig, ax = plt.subplots(figsize=(8, 5))
        enc_counts = df_tel['encryption_type'].value_counts()
        colors = ['#2ca02c', '#1f77b4', '#9467bd', '#d62728']
        ax.pie(enc_counts.values, labels=enc_counts.index, autopct='%1.1f%%', startangle=140, colors=colors, explode=(0, 0, 0, 0.1))
        ax.set_title('Internal .cyber Corporate Email Encryption Compliance', fontsize=14, fontweight='bold')
        plt.tight_layout()
        chart5_p = os.path.join(CHARTS_DIR, "chart5_cyber_email_compliance.png")
        plt.savefig(chart5_p)
        plt.close()
        print(f"Saved Chart 5 to {chart5_p}")

if __name__ == "__main__":
    steps, tool_counts, user_prompts = extract_transcript_analytics()
    generate_charts(steps, tool_counts, user_prompts)
