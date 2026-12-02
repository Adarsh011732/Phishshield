# Frontend & Dashboard Specification Document

**Design status.** This is an earlier concept. Final website design, animation, 3D motion and component choices await the user’s brief in the final delivery phase. See the [delivery plan](README.md).
## Project Name: AR-XAI PhishGuard
**Subtitle:** Adversarially Robust & Explainable AI (XAI) Phishing Detection Engine  
**Project Code:** EXT-012 / AR-XAI  
**Document Version:** 1.0  
**Target Milestone:** MVP Release & Capstone Architecture  
**Status:** Approved for Implementation  

---

## 1. Design Philosophy & User Experience

The AR-XAI PhishGuard dashboard is built for **Security Operations Center (SOC) analysts and Incident Responders** who operate in high-stress, high-throughput triage environments.

### Core Principles:
1. **Immediate Threat Legibility:** An analyst must be able to glance at an email and understand within 3 seconds *why* it was quarantined, without reading 50 lines of raw headers.
2. **Tactical Dark-Mode Aesthetics:** Deep slate and obsidian backgrounds (`#0A0E17`) with vibrant, accessible color accents reduce eye fatigue during 8-hour monitoring shifts.
3. **Interactive Saliency Exploration:** Token-level Integrated Gradients heatmaps are not static screenshots—analysts can hover over tokens to see exact attribution percentages, filter positive vs. negative drivers, and simulate edits.
4. **Zero Fluff & High Density:** Clean typography, monospace token blocks, and compact visual indicators prioritizing actionable data over generic decorative graphics.

---

## 2. Color Palette & Design Tokens

```
Background Deep:         #0A0E17  (Obsidian Void - Main Application Canvas)
Background Surface:      #121826  (Midnight Slate - Cards, Containers, Tables)
Border Subtle:           #1F293D  (Muted Blue-Gray Border for High Contrast)
Border Focus / Active:   #3B82F6  (Vibrant Electric Blue Focus Ring)

Threat Level Critical:   #EF4444  (Crimson Red - High Phishing Probability / Evasion)
Threat Level Warning:    #F59E0B  (Amber Orange - Medium Uncertainty / Homoglyphs)
Threat Level Safe:       #10B981  (Emerald Green - Certified Benign / Normal)
XAI Positive Attribution:#DC2626  (Red Saliency Highlight - Pushes toward Phishing)
XAI Negative Attribution:#2563EB  (Blue Saliency Highlight - Pushes toward Safe)

Text Primary:            #F8FAFC  (High-Contrast Pure White)
Text Secondary:          #94A3B8  (Muted Cool Gray)
Text Accent / Monospace: #38BDF8  (Sky Blue - Code, Hex, Token Representations)
```

---

## 3. Screen Hierarchy & Component Architecture

```
+----------------------------------------------------------------------------------------------------+
| AR-XAI PHISHGUARD   [LIVE STREAM]   [FORENSIC INSPECTOR]   [ROBUSTNESS LAB]   (Active Node: GPU-01)|
+----------------------------------------------------------------------------------------------------+
|                                                                                                    |
|  [VIEW 1: LIVE INCOMING THREAT STREAM]                                                             |
|  +----------------------------------------------------------------------------------------------+  |
|  | Status | Time     | Sender                 | Subject                 | Score | Evasion Tag   |  |
|  |--------|----------|------------------------|-------------------------|-------|---------------|  |
|  | ALERT  | 18:04:12 | secur-alert@paypaI.com | Urgent: Verify Account  | 98.4% | Homoglyph (I) |  |
|  | WARN   | 18:03:45 | billing@vendor.com     | Updated Invoice Terms   | 14.2% | DRIFT DETECTED|  |
|  | PASS   | 18:02:10 | hr@company.internal    | All-Hands Q4 Schedule   | 01.1% | Clean         |  |
|  +----------------------------------------------------------------------------------------------+  |
|                                                                                                    |
|  [VIEW 2: DEEP FORENSIC & TOKEN HEATMAP INSPECTOR]                                                 |
|  +-----------------------------------------+----------------------------------------------------+  |
|  | RAW / SANITIZED EMAIL PREVIEW           | TOKEN ATTRIBUTION HEATMAP (INTEGRATED GRADIENTS)   |  |
|  |                                         |                                                    |  |
|  | From: secur-alert@paypaI.com            | [From:] [secur-alert] [@] [paypaI] (Att: +0.64)    |  |
|  | To: user@company.com                    | [.com]                                             |  |
|  |                                         |                                                    |  |
|  | Subject: Urgent: Verify Account         | [Subject:] [Urgent] (Att: +0.52) [:] [Verify]      |  |
|  |                                         |                                                    |  |
|  | Body:                                   | [Body:] [Your] [account] [is] [suspended] (+0.71)  |  |
|  | Your account is suspended. Please       | [Please] [click] [here] [to] [validate] (+0.43)    |  |
|  | click here to validate credentials.     | [credentials] (+0.58)                              |  |
|  | [Embedded Logo: PayPal_fake.png]        | [OCR Text Detected:] [Pay_Pal_Secure_Login] (+0.39)|  |
|  +-----------------------------------------+----------------------------------------------------+  |
|                                                                                                    |
|  [VIEW 3: COUNTERFACTUAL WHAT-IF PLAYGROUND]                                                       |
|  +----------------------------------------------------------------------------------------------+  |
|  | Original Probability: 98.4% (Phishing) -> Modified Probability: 03.1% (Safe)                 |  |
|  | Edits Applied:                                                                               |  |
|  | 1. Swapped 'suspended' -> 'reviewed' (-42% Phishing Confidence)                              |  |
|  | 2. Replaced 'paypaI.com' with verified 'paypal.com' (-53% Phishing Confidence)                |  |
|  +----------------------------------------------------------------------------------------------+  |
|                                                                                                    |
+----------------------------------------------------------------------------------------------------+
```

---

## 4. Detailed Component Specifications

### 4.1 Token Saliency Heatmap Component
- **Visual Encoding:** Words are displayed as interactive badge tokens.
- **Color Scale:** Tokens with positive attribution scores ($>0$) are styled with an alpha-blended crimson background (`rgba(239, 68, 68, score)`). Tokens with negative attribution ($<0$) are styled with an alpha-blended blue background (`rgba(59, 130, 246, |score|)`).
- **Interactive Tooltip:** Hovering over any token reveals:
  - Exact Integrated Gradients Score (e.g., `+0.7142`).
  - Linguistic Category (e.g., `Urgency Coercion`, `Credential Request`).
  - Character Normalization Flags (e.g., `Normalized from Cyrillic \u0430`).

### 4.2 Attribution Drift Warning Banner
When an email exhibits payload dilution (good-word stuffing):
- An amber pulse banner renders at the top of the Forensic view:
  > **⚠️ ATTRIBUTION DRIFT DETECTED: 91% of benign confidence is localized inside footer disclaimer. The model is being distracted by benign padding. Quarantined via Active Evasion Override.**

### 4.3 Interactive Counterfactual Sandbox
- Analysts can edit or delete words directly inside an editable content window.
- As the analyst pauses typing (300ms debounce), the frontend calls `/api/v1/counterfactual` and smoothly animates the risk dial from Red to Green, illustrating exactly which words caused the classification.

---

## 5. Frontend Technology Stack

| Layer | Technology Choice | Rationale |
| :--- | :--- | :--- |
| **Framework** | Vanilla HTML5 + ES6 JavaScript | Zero build bloat, instantaneous loading, maximum runtime stability. |
| **Styling** | Modern Vanilla CSS3 with Custom Tokens | CSS Grid, Flexbox, glassmorphic card overlays, responsive high-contrast dark theme. |
| **Visual Charts** | Chart.js / Canvas API | Lightweight rendering of radar charts (Robust vs Clean) and attribution histograms. |
| **State Management** | Native ES6 Store & Custom Events | Clean separation of live WebSocket events, selected email state, and sandbox edits. |
