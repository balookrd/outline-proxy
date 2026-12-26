<!-- Wire-chain layer key: every link is coloured by its (transport, tunnel)
     combo and edge-accented by carrier — see WireChain.svelte /
     lib/wsTopology.ts's legWireChain()/wireComboKey(). Sits above the
     per-instance topology so every TCP/UDP wire-chain cell below reads
     without a per-cell legend. -->
<div class="wire-legend">
  <span class="wl-group"><span class="wl-swatch vlws"></span><b>vless/ws</b></span>
  <span class="wl-group"><span class="wl-swatch vlxh"></span><b>vless/xhttp</b></span>
  <span class="wl-group"><span class="wl-swatch ssws"></span><b>ss/ws</b></span>
  <span class="wl-group"><span class="wl-swatch ssxh"></span><b>ss/xhttp</b></span>
  <span class="wl-group"><span class="wl-swatch owf"></span><b>owf</b></span>
  <span class="muted">— combo colour</span>
  <span class="wl-group"><span class="wl-edge h3"></span><b>h3</b><span class="wl-edge h2"></span><b>h2</b><span class="wl-edge h1"></span><b>h1</b></span>
  <span class="muted">— carrier (left edge)</span>
  <span class="muted">active = full text · fallback = square</span>
</div>
