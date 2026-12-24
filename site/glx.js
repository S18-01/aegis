/* glx: a tiny dependency-free WebGL engine (lit meshes, glow points, lines, fog). */
window.GLX=function(canvas,opt){
  opt=opt||{};
  const gl=canvas.getContext("webgl",{antialias:true,alpha:true,premultipliedAlpha:false});
  if(!gl){canvas.style.display="none";return null}
  const sh=(t,s)=>{const o=gl.createShader(t);gl.shaderSource(o,s);gl.compileShader(o);if(!gl.getShaderParameter(o,gl.COMPILE_STATUS))throw gl.getShaderInfoLog(o);return o};
  const prog=(v,f)=>{const p=gl.createProgram();gl.attachShader(p,sh(gl.VERTEX_SHADER,v));gl.attachShader(p,sh(gl.FRAGMENT_SHADER,f));gl.linkProgram(p);
    const u={},a={};const nu=gl.getProgramParameter(p,gl.ACTIVE_UNIFORMS);for(let i=0;i<nu;i++){const n=gl.getActiveUniform(p,i).name;u[n]=gl.getUniformLocation(p,n)}
    const na=gl.getProgramParameter(p,gl.ACTIVE_ATTRIBUTES);for(let i=0;i<na;i++){const n=gl.getActiveAttrib(p,i).name;a[n]=gl.getAttribLocation(p,n)}return{p,u,a}};
  const MESH=prog(`attribute vec3 p;attribute vec3 n;uniform mat4 M,VP;uniform mat3 N;varying vec3 vn,wp;
    void main(){vec4 w=M*vec4(p,1.);wp=w.xyz;vn=N*n;gl_Position=VP*w;}`,
   `precision mediump float;varying vec3 vn,wp;uniform vec3 col,emi,eye,L,Lc,L2,L2c,amb,fog,rimc;uniform float alpha,fn,ff,rim,spec;
    void main(){vec3 Nn=normalize(vn);if(!gl_FrontFacing)Nn=-Nn;vec3 V=normalize(eye-wp);
     float d=max(dot(Nn,L),0.),d2=max(dot(Nn,L2),0.);float s=pow(max(dot(Nn,normalize(L+V)),0.),48.)*spec;
     float r=pow(1.-max(dot(Nn,V),0.),2.2)*rim;
     vec3 c=col*(amb+d*Lc+d2*L2c)+s+emi+rimc*r;
     float f=clamp((length(eye-wp)-fn)/(ff-fn),0.,1.);gl_FragColor=vec4(mix(c,fog,f*f),alpha);}`);
  const PTS=prog(`attribute vec3 p;attribute vec3 c;attribute float s;uniform mat4 VP;uniform float k;varying vec3 vc;
    void main(){gl_Position=VP*vec4(p,1.);gl_PointSize=s*k/max(gl_Position.w,.1);vc=c;}`,
   `precision mediump float;varying vec3 vc;void main(){vec2 q=gl_PointCoord-.5;float d=length(q)*2.;float a=exp(-d*d*3.5)-.03;if(a<=0.)discard;gl_FragColor=vec4(vc*a,a);}`);
  const LIN=prog(`attribute vec3 p;attribute vec4 c;uniform mat4 VP;varying vec4 vc;void main(){gl_Position=VP*vec4(p,1.);vc=c;}`,
   `precision mediump float;varying vec4 vc;void main(){gl_FragColor=vec4(vc.rgb*vc.a,vc.a);}`);

  /* ---- math ---- */
  const persp=(f,a,n,fa)=>{const t=1/Math.tan(f/2);return[t/a,0,0,0,0,t,0,0,0,0,(fa+n)/(n-fa),-1,0,0,2*fa*n/(n-fa),0]};
  const sub=(a,b)=>[a[0]-b[0],a[1]-b[1],a[2]-b[2]],cross=(a,b)=>[a[1]*b[2]-a[2]*b[1],a[2]*b[0]-a[0]*b[2],a[0]*b[1]-a[1]*b[0]];
  const nrm=a=>{const l=Math.hypot(a[0],a[1],a[2])||1;return[a[0]/l,a[1]/l,a[2]/l]};
  const look=(e,t,u)=>{const z=nrm(sub(e,t)),x=nrm(cross(u,z)),y=cross(z,x);
    return[x[0],y[0],z[0],0,x[1],y[1],z[1],0,x[2],y[2],z[2],0,-(x[0]*e[0]+x[1]*e[1]+x[2]*e[2]),-(y[0]*e[0]+y[1]*e[1]+y[2]*e[2]),-(z[0]*e[0]+z[1]*e[1]+z[2]*e[2]),1]};
  const mul=(a,b)=>{const o=new Array(16);for(let c=0;c<4;c++)for(let r=0;r<4;r++){let s=0;for(let k=0;k<4;k++)s+=a[k*4+r]*b[c*4+k];o[c*4+r]=s}return o};
  function model(o){const[rx,ry,rz]=o.r,[sx,sy,sz]=o.s;const cx=Math.cos(rx),sxn=Math.sin(rx),cy=Math.cos(ry),syn=Math.sin(ry),cz=Math.cos(rz),szn=Math.sin(rz);
    // R = Ry*Rx*Rz
    const m00=cy*cz+syn*sxn*szn,m01=-cy*szn+syn*sxn*cz,m02=syn*cx,m10=cx*szn,m11=cx*cz,m12=-sxn,m20=-syn*cz+cy*sxn*szn,m21=syn*szn+cy*sxn*cz,m22=cy*cx;
    let M=[m00*sx,m10*sx,m20*sx,0,m01*sy,m11*sy,m21*sy,0,m02*sz,m12*sz,m22*sz,0,o.p[0],o.p[1],o.p[2],1];
    if(o.parent)M=mul(model(o.parent),M);return M}
  function nmat(M){const a=M[0],b=M[1],c=M[2],d=M[4],e=M[5],f=M[6],g=M[8],h=M[9],i=M[10];
    const A=e*i-f*h,B=-(d*i-f*g),C=d*h-e*g,det=a*A+b*B+c*C||1;
    return[A/det,B/det,C/det,-(b*i-c*h)/det,(a*i-c*g)/det,-(a*h-b*g)/det,(b*f-c*e)/det,-(a*f-c*d)/det,(a*e-b*d)/det]}

  /* ---- geometry ---- */
  function mk(P,Nn){const b=gl.createBuffer();gl.bindBuffer(gl.ARRAY_BUFFER,b);gl.bufferData(gl.ARRAY_BUFFER,new Float32Array(P),gl.STATIC_DRAW);
    const n=gl.createBuffer();gl.bindBuffer(gl.ARRAY_BUFFER,n);gl.bufferData(gl.ARRAY_BUFFER,new Float32Array(Nn),gl.STATIC_DRAW);return{b,n,count:P.length/3}}
  function grid(f,us,vs){const P=[],Nn=[];for(let i=0;i<us;i++)for(let j=0;j<vs;j++){const q=[[i,j],[i+1,j],[i+1,j+1],[i,j],[i+1,j+1],[i,j+1]];
      for(const[u,v]of q){const r=f(u/us,v/vs);P.push(...r[0]);Nn.push(...r[1])}}return mk(P,Nn)}
  const G={
    box(w,h,d){w/=2;h/=2;d/=2;const P=[],Nn=[];const F=[[[1,0,0],[w,-h,-d],[w,h,-d],[w,h,d],[w,-h,d]],[[-1,0,0],[-w,-h,d],[-w,h,d],[-w,h,-d],[-w,-h,-d]],
      [[0,1,0],[-w,h,-d],[-w,h,d],[w,h,d],[w,h,-d]],[[0,-1,0],[-w,-h,d],[-w,-h,-d],[w,-h,-d],[w,-h,d]],[[0,0,1],[w,-h,d],[w,h,d],[-w,h,d],[-w,-h,d]],[[0,0,-1],[-w,-h,-d],[-w,h,-d],[w,h,-d],[w,-h,-d]]];
      for(const[n,a,b,c,e]of F)for(const v of[a,b,c,a,c,e]){P.push(...v);Nn.push(...n)}return mk(P,Nn)},
    sphere(r,s){s=s||24;return grid((u,v)=>{const t=u*Math.PI*2,p=v*Math.PI,n=[Math.sin(p)*Math.cos(t),Math.cos(p),Math.sin(p)*Math.sin(t)];return[[n[0]*r,n[1]*r,n[2]*r],n]},s,Math.ceil(s/2))},
    cyl(r,h,s){s=s||24;const P=[],Nn=[];for(let i=0;i<s;i++){const a=i/s*Math.PI*2,b=(i+1)/s*Math.PI*2;const A=[Math.cos(a),Math.sin(a)],B=[Math.cos(b),Math.sin(b)];
      const q=[[A,-1],[B,-1],[B,1],[A,-1],[B,1],[A,1]];for(const[c,y]of q){P.push(c[0]*r,y*h/2,c[1]*r);Nn.push(c[0],0,c[1])}
      for(const y of[-1,1]){const tri=y>0?[[0,0],B,A]:[[0,0],A,B];for(const c of tri){P.push(c[0]*r,y*h/2,c[1]*r);Nn.push(0,y,0)}}}return mk(P,Nn)},
    torus(R,r,s,t,arc){arc=arc||Math.PI*2;return grid((u,v)=>{const a=u*arc,b=v*Math.PI*2;const n=[Math.cos(a)*Math.cos(b),Math.sin(a)*Math.cos(b),Math.sin(b)];
      return[[Math.cos(a)*(R+r*Math.cos(b)),Math.sin(a)*(R+r*Math.cos(b)),r*Math.sin(b)],n]},s||48,t||12)},
    ico(r,detail){let V=[],t=(1+Math.sqrt(5))/2;const base=[[-1,t,0],[1,t,0],[-1,-t,0],[1,-t,0],[0,-1,t],[0,1,t],[0,-1,-t],[0,1,-t],[t,0,-1],[t,0,1],[-t,0,-1],[-t,0,1]];
      const F=[[0,11,5],[0,5,1],[0,1,7],[0,7,10],[0,10,11],[1,5,9],[5,11,4],[11,10,2],[10,7,6],[7,1,8],[3,9,4],[3,4,2],[3,2,6],[3,6,8],[3,8,9],[4,9,5],[2,4,11],[6,2,10],[8,6,7],[9,8,1]];
      let tris=F.map(f=>f.map(i=>nrm(base[i])));for(let k=0;k<(detail||0);k++){const nt=[];for(const[a,b,c]of tris){const m=(x,y)=>nrm([(x[0]+y[0])/2,(x[1]+y[1])/2,(x[2]+y[2])/2]);
        const ab=m(a,b),bc=m(b,c),ca=m(c,a);nt.push([a,ab,ca],[b,bc,ab],[c,ca,bc],[ab,bc,ca])}tris=nt}
      const P=[],Nn=[];for(const tr of tris){const fnn=nrm(cross(sub(tr[1],tr[0]),sub(tr[2],tr[0])));for(const v of tr){P.push(v[0]*r,v[1]*r,v[2]*r);Nn.push(...(opt.smooth?v:fnn))}}return mk(P,Nn)}
  };

  /* ---- scene ---- */
  const objs=[],lsets=[],psets=[];
  const W={gl,G,objs,cam:{pos:[0,2,8],target:[0,0,0],fov:.8},
    light:{dir:nrm([.5,.9,.6]),col:[1,1,1],dir2:nrm([-.7,.2,-.5]),col2:[.3,.35,.5],amb:[.18,.2,.26]},
    fog:{col:opt.fog||[0,0,0],near:8,far:30},rimc:opt.rimc||[.4,.7,1],
    add(o){o=Object.assign({col:[.8,.8,.8],emi:[0,0,0],a:1,p:[0,0,0],r:[0,0,0],s:[1,1,1],rim:.6,spec:.5,vis:true},o);objs.push(o);return o},
    lines(n){const L={n,pos:new Float32Array(n*6),col:new Float32Array(n*8),b:gl.createBuffer(),c:gl.createBuffer(),used:n,
      update(){gl.bindBuffer(gl.ARRAY_BUFFER,L.b);gl.bufferData(gl.ARRAY_BUFFER,L.pos,gl.DYNAMIC_DRAW);gl.bindBuffer(gl.ARRAY_BUFFER,L.c);gl.bufferData(gl.ARRAY_BUFFER,L.col,gl.DYNAMIC_DRAW)}};lsets.push(L);return L},
    points(n){const S={n,pos:new Float32Array(n*3),col:new Float32Array(n*3),size:new Float32Array(n),b:gl.createBuffer(),c:gl.createBuffer(),s:gl.createBuffer(),used:n,
      update(){gl.bindBuffer(gl.ARRAY_BUFFER,S.b);gl.bufferData(gl.ARRAY_BUFFER,S.pos,gl.DYNAMIC_DRAW);gl.bindBuffer(gl.ARRAY_BUFFER,S.c);gl.bufferData(gl.ARRAY_BUFFER,S.col,gl.DYNAMIC_DRAW);gl.bindBuffer(gl.ARRAY_BUFFER,S.s);gl.bufferData(gl.ARRAY_BUFFER,S.size,gl.DYNAMIC_DRAW)}};psets.push(S);return S},
    mouse:[0,0],frame:null,t:0
  };
  let VP,eye,dpr=1;
  function resize(){dpr=Math.min(window.devicePixelRatio||1,2);const w=canvas.clientWidth,h=canvas.clientHeight;if(canvas.width!==Math.round(w*dpr)||canvas.height!==Math.round(h*dpr)){canvas.width=Math.round(w*dpr);canvas.height=Math.round(h*dpr)}}
  function attr(loc,buf,size){if(loc<0)return;gl.bindBuffer(gl.ARRAY_BUFFER,buf);gl.enableVertexAttribArray(loc);gl.vertexAttribPointer(loc,size,gl.FLOAT,false,0,0)}
  function off(...l){for(const x of l)if(x>=0)gl.disableVertexAttribArray(x)}
  function drawObj(o){const M=model(o),u=MESH.u;gl.uniformMatrix4fv(u.M,false,M);gl.uniformMatrix3fv(u.N,false,nmat(M));
    gl.uniform3fv(u.col,o.col);gl.uniform3fv(u.emi,o.emi);gl.uniform1f(u.alpha,o.a);gl.uniform1f(u.rim,o.rim);gl.uniform1f(u.spec,o.spec);
    attr(MESH.a.p,o.g.b,3);attr(MESH.a.n,o.g.n,3);gl.drawArrays(gl.TRIANGLES,0,o.g.count)}
  function render(){resize();gl.viewport(0,0,canvas.width,canvas.height);gl.clearColor(0,0,0,0);gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);
    const c=W.cam;eye=c.pos;VP=mul(persp(c.fov,canvas.width/Math.max(canvas.height,1),.1,100),look(c.pos,c.target,[0,1,0]));
    gl.enable(gl.DEPTH_TEST);gl.useProgram(MESH.p);const u=MESH.u,l=W.light;
    gl.uniformMatrix4fv(u.VP,false,VP);gl.uniform3fv(u.eye,eye);gl.uniform3fv(u.L,l.dir);gl.uniform3fv(u.Lc,l.col);gl.uniform3fv(u.L2,l.dir2);gl.uniform3fv(u.L2c,l.col2);
    gl.uniform3fv(u.amb,l.amb);gl.uniform3fv(u.fog,W.fog.col);gl.uniform1f(u.fn,W.fog.near);gl.uniform1f(u.ff,W.fog.far);gl.uniform3fv(u.rimc,W.rimc);
    gl.disable(gl.BLEND);gl.depthMask(true);gl.enable(gl.CULL_FACE);
    const vis=objs.filter(o=>o.vis);for(const o of vis)if(o.a>=1)drawObj(o);
    gl.disable(gl.CULL_FACE);gl.enable(gl.BLEND);gl.blendFunc(gl.SRC_ALPHA,gl.ONE_MINUS_SRC_ALPHA);gl.depthMask(false);
    const dz=o=>{const M=model(o);return-Math.hypot(M[12]-eye[0],M[13]-eye[1],M[14]-eye[2])};
    for(const o of vis.filter(o=>o.a<1).sort((a,b)=>dz(a)-dz(b)))drawObj(o);
    off(MESH.a.p,MESH.a.n);
    gl.blendFunc(gl.ONE,gl.ONE);
    gl.useProgram(LIN.p);gl.uniformMatrix4fv(LIN.u.VP,false,VP);
    for(const L of lsets){if(!L.used)continue;attr(LIN.a.p,L.b,3);attr(LIN.a.c,L.c,4);gl.drawArrays(gl.LINES,0,L.used*2)}off(LIN.a.p,LIN.a.c);
    gl.useProgram(PTS.p);gl.uniformMatrix4fv(PTS.u.VP,false,VP);gl.uniform1f(PTS.u.k,canvas.height*.5);
    for(const S of psets){if(!S.used)continue;attr(PTS.a.p,S.b,3);attr(PTS.a.c,S.c,3);attr(PTS.a.s,S.s,1);gl.drawArrays(gl.POINTS,0,S.used)}off(PTS.a.p,PTS.a.c,PTS.a.s);
    gl.depthMask(true)}
  W.render=render;
  let running=false,visible=true,last=0;
  const reduce=window.matchMedia&&matchMedia("(prefers-reduced-motion: reduce)").matches;
  function loop(ts){if(!running)return;const dt=Math.min((ts-(last||ts))/1000,.05);last=ts;W.t+=dt*(reduce?.25:1);
    if(W.frame)W.frame(W.t,dt);for(const L of lsets)L.update();for(const S of psets)S.update();render();requestAnimationFrame(loop)}
  W.start=()=>{if(running)return;running=true;last=0;requestAnimationFrame(loop)};
  W.stop=()=>{running=false};
  W.step=(t)=>{W.t=t;if(W.frame)W.frame(t,1/60);for(const L of lsets)L.update();for(const S of psets)S.update();render()};
  window.addEventListener("pointermove",e=>{const r=canvas.getBoundingClientRect();W.mouse=[((e.clientX-r.left)/r.width-.5)*2,((e.clientY-r.top)/r.height-.5)*2]},{passive:true});
  if("IntersectionObserver"in window)new IntersectionObserver(es=>{for(const e of es){visible=e.isIntersecting;visible?W.start():W.stop()}}).observe(canvas);
  return W;
};
