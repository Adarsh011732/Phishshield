import { lazy, Suspense, useEffect, useRef, useState } from "react";
import { motion, useReducedMotion, useScroll, useTransform, useInView } from "motion/react";
import { ArrowUpRight, ArrowRight, ArrowDown, ChevronLeft, ChevronRight, ScanLine, Fingerprint, Layers3, Play, Orbit, Shield, X, Menu, Crosshair } from "lucide-react";
import "../styles/landing.css";

const Sphere = lazy(() => import("./three/SignalSphere"));
const Game = lazy(() => import("./arcade/PixelDefenderGame"));
const modules = [
  { title: "Email forensics", desc: "Inspect the message, its headers, and the signals behind its verdict.", tab: "scan", icon: ScanLine },
  { title: "Multi-channel scans", desc: "Inspect URLs, QR codes, and HTML in one workspace.", tab: "multichannel", icon: Layers3 },
  { title: "Case review", desc: "Revisit flagged messages and record your triage decisions.", tab: "cases", icon: Fingerprint }
];
const steps = [
  ["Inspect", "Start with the source.", "Paste an email with its original headers. The scanner examines the language and structure of the message."],
  ["Explain", "Read the evidence.", "Review the signals that contributed to the score and compare them with the original message."],
  ["Review", "Make the call.", "Open the case ledger to review flagged messages and record a decision."]
];
const perspectives = [
  ["Security analyst", "Which part of this message deserves a closer look?", "Use the evidence inspector to connect a verdict with specific message features."],
  ["Researcher", "How does the model perform across experiments?", "Compare reported results in the research benchmarks."],
  ["Case reviewer", "What happened after the message was flagged?", "Follow the case through the triage ledger."]
];
function Logo() { return <span className="pg-brand"><span className="pg-mark"><Shield size={24} /><i /></span>PhishGuard<span className="brand-dot">.</span></span>; }

const contours = Array.from({length: 80}, (_, i) => {
  const lat = (i + .5) / 80 * Math.PI - Math.PI / 2;
  return Array.from({length: 100}, (_, j) => {
    const lon = j / 99 * Math.PI;
    const x = Math.cos(lat) * Math.cos(lon), y = Math.sin(lat), z = Math.cos(lat) * Math.sin(lon);
    const r = 131 * (1 + .084 * Math.sin(y * 5 + x * 3) * Math.cos(z * 3));
    return (j ? "L" : "M") + (160 + r*x).toFixed(1) + "," + (160 - r*(y + .092*Math.sin(x*4+z*3)*z)).toFixed(1);
  }).join(" ");
});
function OrbitalFigure({live}) {
  return <figure className="orbital" aria-label="Interactive contour model of the PhishGuard signal sphere">
    <div className="orbit-grid"/><div className="orbit-path outer"/><div className="orbit-path inner"/><div className="sweep-axis"/>
    <div className="sphere-box"><svg className="sphere-poster" aria-hidden="true" viewBox="0 0 320 320"><defs><linearGradient id="spectra"><stop stopColor="#9b66ff"/><stop offset=".53" stopColor="#9c9aff"/><stop offset="1" stopColor="#5ee3ff"/></linearGradient></defs><g transform="rotate(-17 160 160)" fill="none" stroke="url(#spectra)" strokeWidth="1.3">{contours.map((d,i)=><path key={i} d={d}/>)}</g></svg>{live && <Suspense fallback={null}><Sphere/></Suspense>}</div>
    <span className="orb-tag orb-top"><i/> SIGNAL CORE</span><span className="orb-tag orb-bottom">FIG. 01 / SPECTRAL FIELD</span>
    <span className="cross c1">+</span><span className="cross c2">+</span><span className="orb-dot d1"/><span className="orb-dot d2"/>
  </figure>;
}
function Visual({type}) {
  return <div className={'field-art field-'+type} role="img" aria-label={['Message waveform illustration','Link path illustration','Layered signal illustration'][type]}>
    {type === 0 ? <div className="wave-bars">{Array.from({length:49},(_,i)=><i key={i} style={{height:(12+74*Math.abs(Math.sin(i*.39)*Math.cos(i*.15)))+'%'}}/>)}</div> :
    type === 1 ? <div className="link-forms"><i/><i/></div> : <div className="planes"><i/><i/><i/></div>}
  </div>;
}
function Story({reduced}) {
  const ref = useRef(null);
  const [step, setStep] = useState(0);
  const {scrollYProgress} = useScroll({target:ref, offset:["start start","end end"]});
  useEffect(()=>scrollYProgress.on("change", n=>setStep(Math.min(2,Math.floor(n*3)))),[scrollYProgress]);
  return <section id="walkthrough" ref={ref} className={'story-wrap '+(reduced?'static-story':'')}><div className="story-stick"><div className="pg-container story-layout"><div><div className="kicker">Scan walkthrough</div><h2>From inbox<br/>to insight.</h2><div className="step-meter" aria-hidden="true">{steps.map(([name],i)=><i key={name} className={step===i?'current':''}/>)}</div></div><div>{steps.map(([name,title,body],i)=><article className={'step '+(step===i?'current':'')} key={name}><small>0{i+1} / {name}</small><h3>{title}</h3><p>{body}</p></article>)}</div></div></div></section>;
}
function Gallery({openConsole,reduced}) {
  const ref=useRef(null);
  const {scrollXProgress}=useScroll({container:ref});
  const x=useTransform(scrollXProgress,[0,1],[0,-32]);
  const cards=[['Email inspection','Message anatomy','scan'],['URL inspection','Destination trace','multichannel'],['Benchmarks','Model comparison','benchmarks']];
  return <section className="pg-section pg-container" id="gallery"><div className="section-head"><div><div className="kicker">Workspace previews</div><h2>In the field.</h2></div><div className="arrow-group">{[-1,1].map(n=><button key={n} aria-label={n<0?'Previous preview':'Next preview'} onClick={()=>ref.current.scrollBy({left:n*(ref.current.firstChild.offsetWidth+16),behavior:reduced?'instant':'smooth'})}>{n<0?<ChevronLeft/>:<ChevronRight/>}</button>)}</div></div><div className="gallery-track" ref={ref} tabIndex="0" aria-label="Scrollable workspace previews">{cards.map(([name,title,tab],i)=><button className="gallery-card" key={name} onClick={()=>openConsole(tab)}><motion.div style={{x:reduced?0:x}}><Visual type={i}/></motion.div><span className="gallery-caption"><span><small>{name}</small><strong>{title}</strong></span><ArrowUpRight/></span></button>)}</div></section>;
}
function Cursor() {
  const ref=useRef(null);
  useEffect(()=>{
    const el=ref.current;
    function move(e) {
      const art=e.target.closest?.(".field-art");
      el.textContent=art?"View":"";
      el.className="pg-cursor "+(art?"view":e.target.closest?.("button,a")?"link":"");
      el.style.transform="translate("+e.clientX+"px,"+e.clientY+"px) translate(-50%,-50%)";
    }
    function hide(){el.className="pg-cursor hidden-cursor";}
    document.addEventListener("pointermove",move); document.documentElement.addEventListener("pointerleave",hide);
    return ()=>{document.removeEventListener("pointermove",move);document.documentElement.removeEventListener("pointerleave",hide);};
  },[]);
  return <div ref={ref} className="pg-cursor hidden-cursor" aria-hidden="true"/>;
}
export default function Landing({openConsole}) {
  const reduced=useReducedMotion();
  const [desktop,setDesktop]=useState(false), [menu,setMenu]=useState(false), [quote,setQuote]=useState(0), [playing,setPlaying]=useState(false);
  const hero=useRef(null);
  const visible=useInView(hero,{once:true});
  useEffect(()=>{const mq=matchMedia("(min-width: 800px) and (pointer: fine)"); const update=()=>setDesktop(mq.matches);update();mq.addEventListener("change",update);return ()=>mq.removeEventListener("change",update);},[]);
  function glow(e) {if(!desktop||reduced)return;const el=e.currentTarget,r=el.getBoundingClientRect();el.style.setProperty("--mx", (e.clientX-r.left)+"px");el.style.setProperty("--my",(e.clientY-r.top)+"px");el.style.setProperty("--tilt",((e.clientX-r.left)/r.width*4-2)+"deg");}
  function magnet(e){if(!desktop||reduced)return;const el=e.currentTarget,r=el.getBoundingClientRect();el.style.translate=((e.clientX-r.left-r.width/2)*.1)+"px "+((e.clientY-r.top-r.height/2)*.16)+"px";}
  const nav=[["Platform","platform"],["Walkthrough","walkthrough"],["Play","play"]];
  return <motion.div className="pg" initial={{opacity:0}} animate={{opacity:1}} exit={{opacity:0}} transition={{duration:reduced?0:.2}}>
    <div className="intro-flash" aria-hidden="true"><Logo/></div>
    {desktop&&!reduced&&<Cursor/>}
    <header className="pg-header pg-container"><a href="#home" aria-label="PhishGuard home"><Logo/></a><nav className={menu?'expanded':''} aria-label="Main navigation">{nav.map(([name,id])=><a key={id} href={'#'+id} onClick={()=>setMenu(false)}>{name}</a>)}</nav><div className="header-actions"><button className="header-console" onClick={()=>openConsole()}>Open console <ArrowUpRight size={15}/></button><button className="menu-toggle" aria-expanded={menu} aria-label="Toggle navigation" onClick={()=>setMenu(!menu)}>{menu?<X/>:<Menu/>}</button></div></header>
    <main><section className="hero" id="home" ref={hero}><div className="hero-atmosphere"/><div className="pg-container hero-grid"><div className="hero-copy"><div className="signal-label"><i/> AR-XAI <span/> THREAT INTELLIGENCE</div>
    <h1>{["See through","the phish."].map((line,i)=><span className="line" key={line}><motion.span initial={reduced?false:{y:"108%"}} animate={{y:0}} transition={{duration:.74,delay:.23+i*.14,ease:[.16,1,.3,1]}}>{line}</motion.span></span>)}</h1>
    <p>Inspect suspicious messages, trace hidden signals, and see why a phishing email gets flagged.</p><div className="hero-actions"><button className="primary" onClick={()=>openConsole()}>Launch scanner <ArrowUpRight size={18}/></button><a className="secondary" href="#walkthrough"><Play size={14}/> How it works</a></div></div><OrbitalFigure live={desktop&&!reduced&&visible}/></div>
    <div className="pg-container hero-foot"><span><i/> EXPLAINABLE PHISHING DEFENSE</span><a href="#platform">Scroll to explore <ArrowDown size={13}/></a></div></section>
    <section className="pg-section pg-container" id="platform"><div className="kicker">Detection platform</div><h2>Inside PhishGuard.</h2><div className="bento">{modules.map(({title,desc,tab,icon:Icon})=><button key={tab} className="feature" onPointerMove={glow} onPointerLeave={e=>e.currentTarget.style.removeProperty("--tilt")} onClick={()=>openConsole(tab)}><span className="feature-icon"><Icon/></span><ArrowUpRight className="feature-arrow"/><h3>{title}</h3><p>{desc}</p></button>)}</div></section>
    <Story reduced={reduced}/><Gallery openConsole={openConsole} reduced={reduced}/>
    <section className="perspectives pg-container" aria-label="Illustrative user perspectives"><div className="kicker">Illustrative perspectives</div><div aria-live="polite"><h2>“{perspectives[quote][1]}”</h2><p>{perspectives[quote][2]}</p><strong>{perspectives[quote][0]}</strong></div><div className="arrow-group">{[-1,1].map(n=><button key={n} aria-label={n<0?'Previous perspective':'Next perspective'} onClick={()=>setQuote((quote+n+3)%3)}>{n<0?<ChevronLeft/>:<ChevronRight/>}</button>)}</div></section>
    <section className="pg-container pg-section play-section" id="play"><div><div className="kicker">PhishGuard arcade</div><h2>Pixel defender.</h2><p>Intercept incoming threats before they reach your firewall. Survive each wave and beat your best score.</p></div><div className="arcade-shell">{playing?<><Suspense fallback={<p>Loading arcade…</p>}><Game/></Suspense><button className="exit-game" onClick={()=>setPlaying(false)}>Exit game</button></>:<div className="start-screen"><Crosshair size={46}/><h3>Defend the firewall</h3><p>Move with A / D or drag. Click or press Space to fire.</p><button className="primary" onClick={()=>setPlaying(true)}><Play size={15}/> Start game</button></div>}</div></section>
    </main><footer className="pg-footer"><div className="pg-container"><Orbit size={32}/><h2>Inspect a message.</h2><button className="primary" onPointerMove={magnet} onPointerLeave={e=>e.currentTarget.style.translate=""} onClick={()=>openConsole()}>Launch scanner <ArrowRight size={17}/></button><div className="footer-bottom"><Logo/><a href="#home">Back to top ↑</a></div></div></footer>
  </motion.div>;
}
