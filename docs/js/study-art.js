// SPDX-License-Identifier: Apache-2.0
// Display driver for the four byte-wide outputs from each translated study.
// 640 x 400 logical pixels. All coordinates and signal words are deterministic.
window.JANUS_PAINT = function(canvas,n,channels,t,x,y,names) {
  "use strict";
  const [A,B,C,D]=channels, g=canvas.getContext("2d",{alpha:false});
  const ink="#081424",slate="#173451",ice="#d4faff",cyan="#62e3e8",blue="#3986d6",
    coral="#ff786d",gold="#ffbe65",leaf="#a1ea97",lilac="#bd9aff",white="#f9f3de";
  const tau=Math.PI*2, sin=Math.sin,cos=Math.cos, floor=Math.floor,abs=Math.abs;
  function rect(a,b,w,h,c){g.fillStyle=c;g.fillRect(a,b,w,h)}
  function path(p,c,w=1,fill=false){
    if(!p.length)return;
    g.beginPath();g.moveTo(...p[0]);for(let j=1;j<p.length;j++)g.lineTo(...p[j]);
    if(fill){g.closePath();g.fillStyle=c;g.fill()}
    else{g.lineWidth=w;g.strokeStyle=c;g.stroke()}
  }
  const line=(a,b,u,v,c,w=1)=>path([[a,b],[u,v]],c,w);
  function disc(a,b,r,c){g.fillStyle=c;g.beginPath();g.arc(a,b,Math.max(.2,r),0,tau);g.fill()}
  function text(s,a,b,c=ice,size=20,align="left"){
    g.textAlign=align;g.fillStyle=c;g.font="600 "+size+"px ui-monospace, monospace";g.fillText(String(s),a,b)
  }
  function gradient(a,b,c,h=400){
    const z=g.createLinearGradient(0,0,0,h);z.addColorStop(0,a);z.addColorStop(.62,b);z.addColorStop(1,c);return z;
  }
  function stars(k=76){
    for(let i=0;i<k;i++)rect((i*i*19+73*i)%641,(i*173)%307,1+i%3,1+i%3,i%4?"#8faecc":white);
  }
  function paper(){
    for(let i=0;i<640;i+=32)line(i,0,i,400,"#153151");
    for(let i=0;i<400;i+=32)line(0,i,640,i,"#153151");
  }
  function sky(){
    rect(0,0,640,400,gradient("#0a1532","#654777","#ffa971",240));stars();
    disc(465,142,64,"#ffc47b");for(let i=0;i<8;i++)rect(396,144+i*8,140,1+i*.65,"#b96771");
    for(let j=0;j<3;j++){
      const p=[[0,260]];
      for(let k=0;k<=42;k++)p.push([16*k,151+j*25+27*sin(k*.46+j*5)+6*cos(k*1.7)+3*sin(k*4)]);
      path([...p,[660,270]],["#65416a","#3a3458","#221e3a"][j],1,true);
    }
  }
  const hue=(a,s=72,l=61)=>"hsl("+a+" "+s+"% "+l+"%)";
  function pair(a,b){text(a,157,44,ice,19,"center");text(b,480,44,ice,19,"center");line(320,32,320,370,"#33506f")}
  function tile(i,c,size=20,ox=160,oy=40){rect(ox+(i&15)*size,oy+(i>>4)*size,size-1,size-1,c)}
  function ring(a,b,r,c,w=2){g.beginPath();g.arc(a,b,r,0,tau);g.strokeStyle=c;g.lineWidth=w;g.stroke()}
  function arrow(a,b,u,v,c){
    const z=Math.atan2(v-b,u-a);
    line(a,b,u,v,c,2.6);path([[u-10*cos(z-.5),v-10*sin(z-.5)],[u,v],[u-10*cos(z+.5),v-10*sin(z+.5)]],c,3);
  }
  const hex=v=>v.toString(16).toUpperCase().padStart(2,"0");
  function pixels(sprite,a,b,scale,colors){
    sprite.forEach((row,r)=>[...row].forEach((v,k)=>{if(v!==".")rect(a+scale*k,b+r*scale,scale,scale,colors[+v])}));
  }
  function jet(u,v,s){
    pixels(["....1....","...121...","...121...","1.12221.1","112232211","121333121","..4...4..","..5...5.."],u-4*s,v,s,[ink,white,cyan,blue,gold,coral]);
  }
  function skyline(shift,base,h,c,lights){
    for(let j=-2;j<23;j++){
      let a=j*36-((shift%36+36)%36),b=base-(22+((j+31+floor(shift/36))*31%83))*h;
      rect(a,b,35,base-b,c);if(!(j%3))rect(a+12,b-12,4,14,c);
      for(let v=b+7;v<base-3;v+=11)for(let k=4;k<30;k+=8)
        if((floor(v)+j*7+k)%5<2)rect(a+k,v,4,4,lights);
    }
  }
  g.save();g.setTransform(1,0,0,1,0,0);g.lineJoin="round";g.lineCap="round";g.imageSmoothingEnabled=false;
  rect(0,0,640,400,ink);
  switch(n){
    case 8:{
      pair("FOUR TAPS","RESOLVED PIXELS");
      for(let i=0;i<256;i++){
        const u=C[i]*17+22,v=D[i]*17+71;
        for(let j=0;j<4;j++)rect(u+(j&1)*8,v+(j>>1)*8,7,7,A[i]&(1<<j)?gold:slate);
        tile(i,hue(39,86,10+B[i]*.23),17,345,71);
      }
      text("16 × 16",320,379,ice,16,"center");break;
    }
    case 0:{
      paper();
      const m=C,r=D;
      for(let i=0;i<256;i++){
        const a=28+(i&15)*21,b=32+(i>>4)*21;
        rect(a,b,20,20,hue(207-r[i]*.13,66,13+r[i]*.22));
        for(let j=0;j<4;j++)disc(a+[4,14,7,16][j],b+[6,4,16,14][j],2.5,(m[i]>>j)&1?white:"#2f5376");
      }
      text("COVERAGE",399,68,gold);
      for(let k=0;k<5;k++){
        let i=m.indexOf([0,1,5,7,15][k]);
        if(i<0)i=119+k;
        for(let j=0;j<4;j++)disc(410+22*j,111+51*k,8,m[i]&(1<<j)?cyan:slate);
        text(Math.round(r[i]/252*100)+"%",596,118+51*k,white,21,"right");
      }
      break;
    }
    case 1:{
      rect(0,0,640,400,gradient("#0a1225","#173654","#061022"));
      const column=(s,h,c,w)=>{
        const p=[[320-s,215+h],[320-s,193-h*.17],[320-s*.83,194-h*.66],[320,187-h*.97],[320+s*.83,194-h*.66],[320+s,193-h*.17],[320+s,215+h]];
        path(p,c,w);
      };
      for(let j=-12;j<=12;j++)line(320,201,320+j*115,425,"#436187",1.6);
      const ids=Array.from({length:8},(_,k)=>k).sort((a,b)=>A[b]-A[a]);
      for(const i of ids){
        const w=4*B[i],h=w*.7;
        if(w<20)continue;
        column(w,h,"#081329",w*.13);column(w,h,hue(200,50,18+C[i]/6),w*.082);
        column(w*.96,h*.98,"#99f9f3",w*.008);column(w*1.04,h*1.02,gold,w*.009);
        line(320-w,215+h,320+w,215+h,"#69bfc8",1.5);
        for(const k of [-1,1]){disc(320+k*w,198,w*.05,gold);disc(320+k*w,198,w*.024,white)}
      }
      break;
    }
    case 2:case 7:case 9:case 10:case 18:case 120:{
      paper();
      if(n===2){
        for(let i=0;i<256;i++){
          const a=(i&15)-7.5,b=(i>>4)-7.5,r=a*a+b*b;if(r>62)continue;
          const l=1-r/83,z=D[i]*l;tile(i,"rgb("+(C[i]*l+z)+","+(64*l+z)+","+(124*l+z)+")",22,144,24);
        }
        ring(320,200,183,"#7784a1",1);
        for(let j=0;j<3;j++)for(let i=0;i<64;i++)rect(20+j*28,328-i*4,18,3,hue(195+j*36,61,20+[C,D,B][j][i]*.24));
        break;
      }
      for(let i=0;i<256;i++){
        let color=n===7?"rgb("+(32+C[i])+","+(34+D[i]*.8+C[i]*.25)+","+(75+D[i])+")":
          n===9?"rgb("+(D[i]+14)+","+(D[i]*.56+16)+","+(B[i]*.7+54)+")":
          n===10?hue(218-B[i]*27,69,18+D[i]*1.5):n===18?hue(214-C[i]*48,72,17+C[i]*12):[cyan,gold,lilac][D[i]];
        tile(i,color,22,144,24);
        if(n===18&&C[i])disc(155+22*(i&15),35+22*(i>>4),2+C[i],white);
      }
      for(let k=0;k<4;k++){
        const v=channels[k],b=54+k*85;
        text(["A","B","C","D"][k],39,b,white,20);
        for(let i=0;i<16;i++)rect(30+i*5,b+52,4,-(v[i*17]%64)*.64,[cyan,coral,leaf,gold][k]);
        text(hex(v[136]),550,b+21,[cyan,coral,leaf,gold][k],24);
      }
      break;
    }
    case 3:case 5:{
      sky();rect(0,196,640,205,gradient("#221730","#132342","#0b1a2a"));
      const point=i=>n===3?[A[i]*2.95-48,35+B[i]*1.43]:[320+(A[i]-128)*3.3,12+B[i]*2.05];
      for(let j=14;j>=0;j--)for(let i=0;i<15;i++){
        const k=i+16*j,p=[point(k),point(k+1),point(k+17),point(k+16)];
        path(p,hue(n===3?211+B[k]/4:188+D[k]*2,51,11+D[k]/1.65),1,true);
        path([...p,p[0]],n===3?lilac:cyan,1.2);if(n===3)line(...p[0],...p[2],"#563787");
      }
      break;
    }
    case 4:{
      stars();for(let i=0;i<10;i++)line(24,260+i*16,616,260+i*16,"#243b59");
      for(let k=0;k<5;k++){
        const P=i=>[76+k*122+(A[8*k+i]-128)*1.15,207+(B[8*k+i]-128)*1.25+y*2];
        const faces=[[0,1,3,2],[4,5,7,6],[0,2,6,4],[1,3,7,5],[0,1,5,4],[2,3,7,6]];
        const depth=f=>f.reduce((a,b)=>a+C[k*8+b],0);
        for(const face of faces.sort((a,b)=>depth(a)-depth(b))){
          const p=face.map(P);path(p,hue(191+34*k,66,Math.min(80,depth(face)/8-16)),1,true);path([...p,p[0]],white,1.7);
        }
      }break;
    }
    case 6:case 11:case 29:case 122:case 141:{
      pair(...(n===6?["LINEAR","TILED"]:n===11?["TEXELS","ADDRESS"]:n===29?["SOURCE","ZOOM"]:n===122?["BIG ENDIAN","LITTLE ENDIAN"]:["TILE MAP","WINDOW"]));
      for(let i=0;i<256;i++){
        const p=n===6?A[i]:n===11?B[i]*16+A[i]:n===122?(i&252)+B[i]:i;
        const q=n===6?B[i]:n===11?C[i]:n===122?(i&252)+C[i]:i;
        const m=n===6?D[i]:n===122?64*(A[i]&3):n===141?D[i]*7:(i&15)*13+(i>>4)*6;
        const c=hue(160+m*.72,70,35+(m%34));
        tile(p,c,17,22,70);tile(q,n===29?hue(190+C[i]*10,60,28+C[i]*3):n===141&&C[i]?gold:c,17,345,70);
        if((i&255)===(t&255)){for(const [z,o] of [[p,22],[q,345]])rect(o+(z&15)*17,70+(z>>4)*17,16,16,gold)}
      }break;
    }
    case 12:case 17:{
      if(n===12){
        for(let j=0;j<2;j++){
          rect(0,j*200,640,200,gradient(j?"#104763":"#102042",j?"#0c3256":"#393368",ink));
          for(let i=0;i<72;i++){
            if((C[i]>>7)!==j)continue;
            const a=(j?B[i]:A[i])*2.5,b=C[i]*1.55;
            line(a,b-11,a,b,D[i]?gold:"#619dce",2);disc(a,b,i%5+1,D[i]?gold:ice);
          }
        }
        rect(0,195,640,10,"#061222");const u=y*20;line(u-42,366,u,378,cyan,9);line(u,378,u+42,366,cyan,9);
      }else{
        rect(0,0,640,400,"#11030b");
        for(let k=0;k<2;k++)for(let i=0;i<84;i++){
          let a=(k?B:A)[i]*1.18+14+302*k,h=C[i]*1.52+31;
          g.strokeStyle=hue(355,97,32+D[i]*.3);g.lineWidth=2;g.strokeRect(a-6,h-6,12+D[i]/8,12+D[i]/8);
        }
        line(320,0,320,400,"#85223c",3);
      }break;
    }
    case 13:{
      const sun=52+x*17;
      rect(0,0,640,400,gradient("#252048","#dc6d65","#ffce78",220));disc(sun,118,52,"#fff2be");
      for(let i=0;i<160;i++){
        const h=159+28*cos(i*.067)+17*sin(i*.174)+D[i]*4;
        rect(i*4,h,4,251-h,"#423457");rect(i*4,204+24*sin(i*.05),4,60,"#172f48");
      }
      for(let r=0;r<45;r++)for(let i=0;i<80;i++){
        const k=(r*17+i+(t>>2))&255,h=C[k],near=abs(sun-8*i)<(r+4)*.93;
        rect(i*8,220+r*4,8,4,"rgb("+(12+h/6)+","+(64+h*.37)+","+(94+h*.31)+")");
        if(near&&B[k]>76)rect(i*8,220+r*4,8,2,gold);
      }
      const a=(t%300)*2;
      path([[a,272],[a+48,272],[a+39,282],[a+8,282]],ink,1,true);
      path([[a+22,265],[a+22,208],[a+47,265]],white,1,true);break;
    }
    case 14:{
      sky();for(let j=0;j<16;j++)for(let i=0;i<16;i++){
        const k=16*j+i,w=5+j*2.18,a=320+(i-8)*w,b=165+j*15;
        path([[a,b],[a+w,b],[a+w+(i-7)*2,b+16],[a+(i-8)*2,b+16]],((B[k]>>3)^(C[k]>>3))&1?gold:slate,1,true);
      }break;
    }
    // Road strips, projected cels and reflected playfields.
    case 15:case 36:case 25:{
      sky();
      if(n===36)skyline(t,180,1.24,"#302341",gold);
      const base=n===25?135:170,dy=(400-base)/128;
      for(let r=0;r<128;r++){
        let a=A[r]*2.5,b=B[r]*2.5;
        if(n!==25){const span=B[r]*(n===36?1.22:2.9);b=a+span;a-=span}
        const v=base+r*dy,h=n===25?C[r]:D[r],z=(b-a)/36;
        rect(0,v,640,dy+1,(h&32)?"#392451":"#462955");
        rect(a-2*z,v,b-a+4*z,dy+1,(h&16)?white:coral);
        rect(a,v,b-a,dy+1,n===25?hue(201+h/2,52,20+(h&15)):h&32?"#394061":"#313852");
        if(h&32)for(let k of [12,24])rect(a+k*z,v,z*.58,dy+1,gold);
        if(n===25)for(let i=-2;i<3;i++)rect((b+a)*.5+i*z*5,v,z*2,dy+1,(h&16)?leaf:cyan);
        if(n===36&&r%20===3){
          const u=a-35;
          if(!C[r])jet(u,v-32,4);
          rect(u+2,v-40,6,45,ink);rect(u-16,v-40,36,9,cyan);
          if(C[r])jet(u,v-32,4);
        }
      }
      if(n===15){
        const u=296+(x-15)*5;
        rect(u-6,338,108,12,"#181832");
        pixels(["...111111...","..12222221..",".1333333331.","444444444444","455433334554","444411114444",".00......00."],u,286,8,[ink,ice,blue,slate,coral,gold]);
      }
      break;
    }
    case 40:{
      for(let i=0;i<128;i++){
        const v=i*3.125,a=A[i]*2.5,b=B[i]*2.5;
        rect(0,v,640,4,"#152641");
        for(let j=0;j<2;j++){
          const u=j?b:a;
          rect(j?u:0,v,j?640-u:u,4,C[i]&16?"#407b61":"#4b9265");
          rect(u-5,v,10,4,C[i]&8?gold:leaf);
          if((C[i]&15)===2)rect(u+(j?22:-51),v,28,9,ink);
        }
      }
      jet(D[0]*2.5,270,7);break;
    }
    case 47:{
      rect(0,0,640,400,gradient("#080e21","#392338","#8d5046"));stars();
      for(let j=0;j<26;j++)line(320,200,50*j-300,400,"#cc7959");
      for(let j=4;j<24;j++)rect(0,200+j*j*.45,640,2,"#cc7959");
      for(let i=0;i<256;i++){
        const h=B[i]*1.65,u=i*2.5;
        rect(u,200-h,3,2*h,hue(190+((C[i]>>5)&3)*9,46,D[i]/4));
        for(let j=0;j<6;j++){
          const a=200-h+j*h/3;
          rect(u,a,3,h/22,ink);
          if(((C[i]+16*(j&1))&31)<4)rect(u,a,3,h/3,ink);
          if(j===1&&(C[i]&31)<6)rect(u,a+6,3,h/5,gold);
        }
        rect(u,200+h,3,4,cyan);
      }break;
    }
    case 19:case 41:{
      sky();rect(0,252,640,148,"#251936");
      for(let r=0;r<128;r++){
        const l=42+A[r]*2.1,w=(B[r]-A[r])*2.1,b=58+r*2.24;
        if(n===41){
          rect(l,b,w,3,"#355574");rect(l,b,C[r]*2.1,3,hue(182+r*.6,71,42+(r&15)));
          if(r%12===0)rect(l,b,w,2,ice);
        }else{
          const z=D[r],s=w/32;
          for(let j=0;j<32;j++){
            const d=(j-15.5)**2+((r-64)/4)**2;
            const col=d<71&&d>31?gold:d<31?ink:(j+(r>>3))%8<2?coral:hue(200+z*.24,82,30+z*.26);
            rect(l+j*s,b,s+1,3,col);
          }
          rect(l,b,4,3,white);rect(l+w,b,4,3,gold);
        }
      }
      break;
    }
    // Pixel pipelines expose individual bitplanes or decoded colour indices.
    case 137:{
      // Keep the plane enable bits visible even when a write preserves the old bit.
      for(let k=0;k<4;k++){
        const a=35+k*150,c=[cyan,coral,gold,leaf][k];
        const enabled=!!C[k];
        text("PLANE "+k,a+60,42,c,19,"center");
        for(let i=0;i<64;i++){
          const j=4*i+k,v=65+i*4;
          for(let b=0;b<8;b++){
            const bit=128>>b;
            rect(a+b*15,v,14,4,(D[j]&bit)?c:slate);
            if((D[j]^B[j])&bit)rect(a+b*15+4,v,6,4,white);
          }
        }
        rect(a,335,119,39,enabled?c:slate);
        text(enabled?"WRITE":"HOLD",a+59,361,enabled?ink:ice,17,"center");
      }
      break;
    }
    case 16:case 21:case 33:case 35:case 37:case 38:case 43:{
      const cga=[ink,cyan,"#ed53bc",ice],apple=["#962dcb","#13bc5c","#f9751c","#3da2e5"];
      const cols=[ink,"#7f77cc","#e08586","#ffe2a4","#172456","#605aa3","#6abcdf","#f1eabd",
        "#143859","#328f99","#88cf9a","#ffe0a1","#442455","#995171","#e29560","#f4ecd1"];
      if(n===16){rect(0,0,640,400,gradient("#151331","#225781","#94c3a2"));stars()}
      if(n===21){rect(0,0,640,400,gradient("#1a1751","#635384","#ea9668"));stars();disc(476,131,72,gold)}
      if(n===35)sky();
      if(n===37){disc(320,193,153,"#271936");ring(320,193,155,lilac,2)}
      if(n===38){paper();stars()}
      if(n===43){
        for(let i=0;i<25;i++)line(320,186,i*52-310,369,"#853977");
        for(let i=0;i<14;i++)rect(0,184+i*i,640,2,"#853977");
      }
      for(let i=0;i<256;i++){
        const a=32+(i&7)*72,b=24+(i>>3)*10,mask=1<<(i&7);
        for(let j=0;j<8;j++){
          const bit=v=>v[i]>>(7-j)&1;
          let color;
          if(n===16)color=cols[4*D[i]+bit(B)+bit(C)*2];
          if(n===21)color=cols[bit(A)+bit(B)*2+bit(C)*4+bit(D)*8];
          if(n===33)color=bit(D)?cols[(A[i]+B[i]+1)&15]:slate;
          if(n===35)color=cols[j<4?B[i]:C[i]];
          if(n===37)color=bit(A)?apple[D[i]]:ink;
          if(n===38)color=cols[bit(A)*2+bit(B)*4+bit(C)*8];
          if(n===43)color=cga[bit(D)?C[i]:A[i]];
          const u=a+j*9,p=u-320,q=b-176;
          if(n===16){
            // Two planes select the scales, attribute bits select a colour family.
            const fish=(cx,cy,rx,ry,dir)=>{
              const h=(u-cx)*dir/rx,k=(b-cy)/ry;
              if(h*h+k*k>1&&!(h<-0.68&&h>-1.42&&abs(k)<(-h-.68)*1.14))return;
              rect(u,b,9,10,h>.4&&h<.61&&k>-.35&&k<.05?white:color);
            };
            fish(355,145,148,77,1);fish(161,262,83,43,-1);fish(524,289,62,31,1);
            if(b>324-16*cos(u/41))rect(u,b,9,10,color);
          }else if(n===21){
            const peak=220-125*Math.exp(-((p-53)**2)/6800)+24*cos(p/27);
            if(b>peak)rect(u,b,9,10,b<peak+12?ice:color);
            else if(b<125&&bit(A))rect(u,b,4,3,color);
          }else if(n===33){
            const h=(i>>3),Band=42+(i&7)*40;
            rect(38+(h&7)*12+Math.floor(h/8)*136,Band+j*5,11,4,color);
            if(!j)rect(561,Band+4,40+((C[i]>>3)&7),4,B[i]&1?gold:cyan);
          }else if(n===35){
            for(const [cx,cy,r] of [[160,133,75],[338,193,104],[508,103,60]]){
              const h=(u-cx)/r,k=(b-cy)/r;
              if(h*h+k*k<1||(k>.4&&k<1.24&&abs(h)<1.23-k*.79))rect(u,b,9,10,color);
            }
          }else if(n===37){
            if(p*p+q*q<20400)rect(u+(B[i]?4:0),b,9,10,color);
          }else if(n===38){
            const r=3.2+(i>>3)*4.8,theta=((i&7)*8+j)*tau/64+.008*r;
            rect(315+r*1.65*cos(theta),181+r*sin(theta),6+r*.06,6,color);
          }else if(n===43){
            const v=27+(i>>4)*18+9*A[i],u=32+((i&15)*4+(j>>1))*9;
            if(j&1)rect(u,v,9,9,color);
          }
        }
        if(i<8){
          const s=hex(A[i])+" "+hex(B[i]);text(s,a+2,378,(mask&D[i])?gold:ice,17);
        }
      }
      if(n===16){
        for(let j=0;j<12;j++)ring(513+26*sin(j*3.1),35+(j*17+t*3)%151,2+j%5,ice,1.4);
        for(let j=0;j<5;j++)path([[33+j*19,341],[46+j*18,302],[36+j*20,278]],leaf,4);
      }
      if(n===35)for(const [a,b,h] of [[160,133,75],[338,193,104],[508,103,60]]){
        line(a-19,b+h,a-8,b+h*1.46,white);line(a+19,b+h,a+8,b+h*1.46,white);
        rect(a-11,b+h*1.4,26,15,gold);rect(a-11,b+h*1.4+5,26,4,"#965751");
      }
      if(n===37){
        g.save();g.translate(320,185);g.rotate(-.28);g.scale(1,.21);ring(0,0,241,gold,12);ring(0,0,227,white,3);g.restore();
      }
      if(n===38)disc(320,183,18,ink);
      if(n===43)jet(320,274,7);
      break;
    }
    case 34:{
      const inks=[ink,blue,coral,"#d547bc",cyan,leaf,gold,white];
      for(let i=0;i<256;i++){
        const u=(i&15)*40,v=(i>>4)*25;
        rect(u,v,40,25,inks[A[i]]);rect(u,v+(i%4)*5,40,4,inks[B[i]]);
        if(D[i]){rect(u+7,v,26,25,inks[B[i]]);rect(u,v+6,40,13,inks[B[i]])}
      }
      break;
    }
    case 20:{
      sky();skyline(B[0],204,.96,"#45385b","#dfa286");skyline(A[0],272,1.1,"#171e40","#76b9d6");
      const sea=["#1b2a50","#2b4773","#3a6091","#41799c","#5988a9","#c57d90"];
      for(let i=0;i<128;i++){
        const v=i+272,u=C[i];
        rect(0,v,640,1,sea[5-(i>>5)]);
        for(let k=0;k<6;k++)rect((127*k-u+(i>>2)*31+640)%640,v,12+((i+u)&31),1,k===3?gold:sea[(i>>5)]);
      }jet(162,120,4);break;
    }
    case 31:case 39:{
      sky();skyline(t*.5,402,1.25,"#171831","#985478");
      const bird=["...1...1...","..121.121..",".132111231.","..1233321..","...12121...","..11...11.."];
      function draw(i){
        const u=(n===31?A[i]:B[i])*2.5,v=(n===31?B[i]*1.85:C[i]*1.45);
        const col=n===31?(D[i]?coral:[blue,lilac,cyan,leaf][C[i]]):hue(A[i]*43);
        pixels(bird,u-17,v,3,[ink,col,white,ink]);
      }
      if(n===31){
        for(let i=0;i<28;i++)if(C[i]<2)draw(i);
        rect(y*17.5,0,60,400,"#1b2446");for(let i=0;i<12;i++)rect(6+y*17.5,i*36,48,7,cyan);
        for(let i=0;i<28;i++)if(C[i]>=2)draw(i);
      }else for(let i=0;i<48;i++)draw(i);
      break;
    }
    case 45:{
      sky();
      for(let i=0;i<63;i++){
        const u=A[i]*2.5,v=B[i]*1.54;
        for(let k=0;k<24;k++){
          const h=C[i]/9;
          rect(u,v+k*h,27,h+1,k===0?gold:hue(199+D[i]*3,46,20+(i%4)*5));
          if(k%3===1)rect(u+6,v+k*h,12,h,(i*k)%5?blue:ice);
        }
      }
      skyline(t*2,408,.8,ink,gold);break;
    }
    case 46:{
      const c=["#112f2a","#376251","#86a972","#c5d494"];
      rect(0,0,640,400,c[3]);disc(423,123,53,c[2]);
      skyline(B[0],226,1.1,c[2],c[3]);skyline(A[0],376,1.8,c[0],c[2]);
      for(let i=0;i<128;i++)if(C[i]){
        rect(0,i*3.125,640,4,c[1]);for(let k=-1;k<14;k++)rect(k*53+((i>>3)&1)*25,i*3.125,49,3,c[(i&7)===0?1:D[i]]);
      }
      break;
    }
    case 23:{
      rect(0,0,640,400,"#d7e1c6");
      for(let j=0;j<20;j++)rect(0,j*24,640,1,"#a6bba1");
      let p=[],q=[];
      for(let i=0;i<256;i++){
        const a=17+i*2.36,b=B[i]*1.75;
        p.push([a,b]);q.push([a,C[i]*1.75]);
        if(D[i]===0)disc(a,b,4,"#8b4e41");
      }
      path(p,"#8b4e41",2);path(q,"#0d524b",4);
      text("SAMPLES",22,58,"#8b4e41");text("FILTER",616,58,"#0d524b",20,"right");break;
    }
    case 24:{
      pair("TOUCH","VIEW");
      for(let i=0;i<256;i++)for(let j=0;j<2;j++){
        const a=31+(j?C:A)[i]+j*320,b=86+(j?D:B)[i];
        rect(a,b,7,7,hue(i*1.4));if(!i)ring(a+3,b+3,15,white,4);
      }break;
    }
    case 27:case 124:case 143:{
      for(let i=0;i<256;i++){
        const u=B[i]-128,v=C[i]-128,a=A[i],col=n===27?[a+v*1.4,a-u*.34-v*.71,a+1.77*u]:n===124?[a,B[i],C[i]]:[B[i]*17,C[i]*17,D[i]*17];
        const fill="rgb("+col.join(",")+")",p=i&15,q=i>>4;
        if(n===143){
          const angle=p*tau/16,r=q*13;
          path([[320+cos(angle)*r,200+sin(angle)*r],[320+cos(angle+.4)*r,200+sin(angle+.4)*r],
            [320+cos(angle+.4)*(r+14),200+sin(angle+.4)*(r+14)],[320+cos(angle)*(r+14),200+sin(angle)*(r+14)]],fill,1,true);
        }else{
          rect(40*p,25*q,40,25,fill);
          if(n===124&&D[i])line(40*p+7,25*q+19,40*p+32,25*q+6,white,2);
        }
      }break;
    }
    case 28:{
      rect(0,0,640,400,"#bac7ad");
      for(let i=0;i<256;i++){
        tile(i,"#adbaa1",23,136,16);
        g.globalAlpha=C[i]?.85:.13+D[i]/476;tile(i,"#173028",23,136,16);
        g.globalAlpha=1;
      }break;
    }
    case 30:{
      for(let i=0;i<256;i++){
        const color="rgb("+[A[i],B[i],C[i]].join(",")+")";
        rect(0,i*1.563,640,2,color);
        const a=118*sin(i*.043+t*.07),b=74*cos(i*.043+t*.07);
        rect(249+a,1.563*i,142,2,ink);rect(264+b,1.563*i,112,2,color);
      }
      text("COPPER",320,224,ink,82,"center");text("COPPER",316,220,white,82,"center");break;
    }
    case 91:{
      stars();const rows=[];
      for(let i=0;i<256;i++)for(let j=0;j<3;j++){
        const k=(i+j*85)&255;
        rows.push([C[k],A[i]*2.5,200+(B[k]-124)*2.05,(D[k]>>2)+110*j]);
      }
      for(const [z,a,b,h] of rows.sort((p,q)=>p[0]-q[0])){
        const r=4+z*.085;
        disc(a,b,r+1,ink);disc(a,b,r,hue(h,72,30+z*.2));disc(a-1,b-r*.55,2,ice);
      }
      break;
    }
    case 42:case 126:{
      paper();const color=n===42?cyan:leaf;
      g.globalCompositeOperation="lighter";
      for(let pass=0;pass<2;pass++)for(let i=1;i<256;i++){
        if(D[i])continue;
        const c=color;
        g.globalAlpha=(pass?.46:.04)+C[i]*(pass?.002:.0003);
        line(64+A[i-1]*2,22+B[i-1]*1.4,64+A[i]*2,22+B[i]*1.4,c,pass?2:10);
      }
      g.globalAlpha=1;disc(64+A[255]*2,22+B[255]*1.4,4,white);break;
    }
    case 44:{
      rect(0,0,640,400,gradient(ink,slate,"#3c7587"));stars();
      for(let i=0;i<24;i++){
        g.save();g.translate(58+104*(i%6),54+96*(i/6|0));
        g.transform((A[i]-128)/46,(B[i]-128)/46,(C[i]-128)/46,(D[i]-128)/46,0,0);
        jet(0,-25,6);g.restore();
      }break;
    }
    case 48:{
      paper();
      for(let j=0;j<2;j++){
        const c=j?gold:cyan,b=j?287:112;
        disc(67,b,20,c);
        for(let r=0;r<4;r++)ring(67,b,31+r*11,c,1);
        path([[67,b],[212,b],[320,200],[428,b],[560,b]],c,4);
        for(let k=0;k<8;k++)disc(88+k*17,b,3+channels[j][k*31]/16,white);
        const out=channels[j+2];for(let k=0;k<32;k++)
          rect(425+k*5,b+(j?14:-14),4,(j?1:-1)*out[k*8]*.34,c);
        text(j?"DIFFERENCE²":"SUM²",506,b+(j?-14:32),ice,18,"center");
      }
      path([[320,150],[370,200],[320,250],[270,200]],slate,1,true);
      line(282,238,358,162,white,5);break;
    }
    case 49:{
      const loc=i=>[68+72*((i>>3)&1?7-(i&7):i&7),68+88*(i>>3)];
      for(let i=0;i<32;i++){
        const [a,b]=loc(A[i]);if(i<31)line(a,b,...loc(A[i+1]),C[i]?gold:slate,C[i]?6:3);
        disc(a,b,18,D[i]?coral:B[i]?gold:slate);if(D[i])ring(a,b,28,ice,2);
        text(A[i],a,b+6,B[i]||D[i]?ink:ice,15,"center");
      }break;
    }
    case 51:case 55:case 96:{
      const colors=[cyan,gold,leaf,coral],decimal=n!==51;
      const names=n===55?["UNITS IN","SUM","UNITS","CARRY"]:n===51?["IN","TRIT","CARRY","NEXT"]:["A","B","CARRY","OUT"];
      for(let j=0;j<4;j++){
        const a=88+155*j,c=decimal?"#e8b97a":colors[j],v=channels[j][0];
        text(names[j],a,66,c,19,"center");
        ring(a,203,68,c,4);ring(a,203,60,c,1);
        const m=n===55&&j===1?20:decimal?10:3;
        for(let k=0;k<m;k++){
          const r=(k-v)*tau/m;
          line(a+sin(r)*60,203-cos(r)*60,a+sin(r)*67,203-cos(r)*67,c,4);
          if(m<=10)text(decimal?k:["−","0","+"][k],a+sin(r)*47,209-cos(r)*47,v===k?white:c,16,"center");
        }
        path([[a,140],[a-7,121],[a+7,121]],coral,1,true);
        text(decimal?v:["−1","0","+1"][v],a,216,white,34,"center");
        for(let i=0;i<12;i++)rect(a-60+i*10,353,8,-6-channels[j][i]*(m<5?19:55/m),c);
      }
      break;
    }
    case 52:{
      const points=[84,238,400,554],cols=[cyan,lilac,gold,cyan];
      for(let j=0;j<4;j++){
        const a=points[j];text(["A","B","A + B","− B"][j],a,56,cols[j],24,"center");
        for(let i=0;i<12;i++){
          const v=channels[j][i*13],b=80+i*24;
          for(let k=0;k<8;k++)rect(a-55+k*14,b,12,19,v&(128>>k)?cols[j]:slate);
        }if(j<3)arrow(a+60,219,points[j+1]-63,219,white);
      }break;
    }
    case 57:case 60:{
      const pos=k=>[320+168*cos(k*tau/32),200+158*sin(k*tau/32)];
      for(let i=0;i<32;i++){
        const u=pos(A[i]),k=n===57?D[i]:B[i],v=pos(k);
        if(k===255)continue;
        g.beginPath();g.moveTo(...u);g.quadraticCurveTo(320,200,...v);g.strokeStyle=i===0?gold:n===60?"#307caa":"#79569f";g.lineWidth=i===0?4:1.6;g.stroke();
      }
      for(let i=0;i<32;i++){
        const a=pos(A[i]),c=n===60?(A[i]&C[i]?cyan:lilac):[coral,lilac,cyan,leaf][B[i]];
        disc(...a,11,c);if(!i)ring(...a,16,gold,3);text(hex(A[i]),a[0],a[1]+4,ink,12,"center");
      }
      text(n===60?"XOR":"TAG",64,180,ice,19,"center");text(hex(n===60?C[0]:B[0]),64,218,gold,31,"center");break;
    }
    // Four aligned traces. Timing diagrams use a staircase, analogue outputs a polyline.
    case 53:case 58:case 59:case 63:case 64:case 65:case 66:case 67:
    case 68:case 69:case 70:case 72:case 73:case 83:case 84:case 86:case 87:{
      const analog=[68,83,84,86,87].includes(n),m=analog?256:n===70?128:64;
      const labels=names||["A","B","C","D"];
      paper();
      const flag={53:1,58:2,59:2,63:2,65:3,66:3,67:2,69:3,70:3,72:3,73:3}[n];
      if(flag!=null)for(let i=0;i<m;i++)if(channels[flag][i])
        rect(137+i*480/m,12,480/m,369,n===69?"#674623":n===72?"#69313a":"#183f47");
      for(let j=0;j<4;j++){
        const v=channels[j],c=[cyan,gold,lilac,n===72?coral:leaf][j],p=[],b=86+j*96;
        const max=Math.max(1,...v);
        text(labels[j],17,b-39,c,16);text(hex(v[0]),17,b-9,ice,24);
        line(138,b,618,b,"#3e5168");
        for(let i=0;i<m;i++){
          const a=137+i*480/m,h=b-v[i]/max*58;
          if(i&&!analog)p.push([a,p.at(-1)[1]]);
          p.push([a,h]);
        }
        if(analog){g.globalAlpha=.18;path(p,c,10);g.globalAlpha=1}
        path(p,c,2.4);disc(...p[0],4,white);
      }
      if(n===87)line(137,12,137,380,coral,2);
      break;
    }
    case 71:{
      const a=A[0]*tau/8;
      ring(215,199,145,slate,13);
      for(let k=0;k<8;k++){
        const u=215+126*cos(k*tau/8),v=199+126*sin(k*tau/8);
        disc(u,v,24,k===A[0]?white:k%2?gold:cyan);text(k,u,v+7,ink,20,"center");
      }
      disc(215,199,72,slate);arrow(215,199,215+91*cos(a),199+91*sin(a),white);disc(215,199,15,white);
      for(let j=0;j<2;j++){
        text("COIL "+(j?"B":"A"),418,118+j*117,white);
        for(let k=0;k<22;k++)rect(418+9*k,135+j*117,7,46,channels[j+1][k]?(j?gold:cyan):slate);
      }break;
    }
    case 76:{
      sky();skyline(t/2,407,1.2,ink,"#975979");
      for(let i=0;i<4;i++){
        for(let j=0;j<3;j++){
          g.globalAlpha=j===2?1:.4;jet(60+channels[j][18*i]*4,31+89*i,7);
        }
        g.globalAlpha=1;line(60+A[18*i]*4,91+i*89,60+B[18*i]*4,91+i*89,gold,2);
      }break;
    }
    case 77:{
      for(let i=0;i<256;i++){
        const h=D[i],v=i*1.563;
        rect(0,v,640,1.7,hue(224-h*.13,48,15+h/10));
        const w=(i<128?i:255-i)*1.5;
        rect(318-w,v,w*2,1.7,hue(h,82,57));
        rect(314-w+2*w*h/255,v,12,1.7,white);
        rect(12,v,22,1.7,A[i]&1?gold:cyan);
      }break;
    }
    case 78:case 79:case 123:{
      paper();
      for(let i=0;i<256;i++){
        const a=63+32*(i&15),b=24+22*(i>>4);
        if(n===78){
          rect(a,b,31,21,D[i]?cyan:slate);
          disc(a+16,b+10,3,(C[i]&127)<12?gold:ink);
        }else if(n===79){
          rect(a,b,31,21,"rgb("+[D[i],A[i],B[i]*3].join(",")+")");if(C[i]!==D[i])rect(a,b,6,6,ice);
        }else{
          rect(a,b,31,21,hue(208,47,15+B[i]));if(C[i])disc(a+15,b+10,9,hue(D[i],81,67));
        }
      }break;
    }
    case 80:{
      paper();
      for(let i=0;i<32;i++){
        const a=27+18.8*i;
        rect(a-7,126,14,-B[i]*1.82-3,D[i]?cyan:slate);
        line(a,126,a,165,blue,2);line(a,165,55+75.2*(i>>2),222,blue,2);
        if(i%4===0){
          const m=a+28;disc(m,235,24,slate);text(C[i],m,242,ice,17,"center");
          rect(m-21,277,42,C[i]*.61+2,gold);
        }
      }break;
    }
    case 81:{
      sky();rect(0,268,640,132,"#1b2d48");line(0,322,640,322,cyan,3);
      const pts=Array.from({length:64},(_,i)=>[32+9*A[i],307-B[i]*1.12]).sort((a,b)=>a[0]-b[0]);
      path(pts,gold,2);
      for(let i=0;i<64;i+=3)disc(32+9*A[i],307-B[i]*1.12,4,D[i]?coral:ice);
      disc(32+9*A[0],307-B[0]*1.12,16,white);break;
    }
    case 82:case 85:{
      for(let i=0;i<32;i++){
        const a=32+18*i;
        if(n===82){
          rect(a,268,16,-C[i]*7-3,D[i]?cyan:coral);
          for(let j=0;j<B[i];j++)rect(a,277+j*8,16,6,D[i]?gold:slate);
        }else for(let j=0;j<8;j++){
          const k=j*32+i;rect(a,280-B[k]*8,16,28,[cyan,lilac,gold,coral][C[k]]);
        }
        rect(a,321,17,53,i?ice:gold);if(![2,6].includes(i%7))rect(a+11,320,10,31,ink);
      }break;
    }
    // Word and stream studies expose the actual guest bytes, MSB at the left.
    case 22:case 61:case 62:case 94:case 103:case 104:case 106:case 107:case 110:case 130:case 133:case 134:{
      const colors=[cyan,gold,lilac,leaf],labels=names||["A","B","C","D"];
      for(let j=0;j<4;j++){
        const a=143,v=channels[j],b=38+92*j;
        text(labels[j],21,b+19,colors[j],17);text("0x"+hex(v[0]),20,b+48,ice,22);
        for(let k=0;k<8;k++){
          const p=a+46*k,set=v[0]>>(7-k)&1;
          rect(p,b,40,54,set?colors[j]:slate);
          text(set,p+20,b+36,set?ink:ice,23,"center");
          for(let h=0;h<13;h++)if(v[h+1]>>(7-k)&1)rect(525+h*7,b+k*7,6,5,colors[j]);
          if(j<3&&n===107&&!j)line(p+20,b+56,a+(7-k)*46+20,b+90,set?gold:slate,2);
          if(n===22&&!j)line(p+20,b+56,a+((k+D[0])&7)*46+20,b+90,set?gold:slate,2);
        }
      }
      break;
    }
    case 26:case 56:case 75:case 109:case 116:{
      const size=n===109?x+2:32;
      if(n===109){
        for(let j=0;j<size;j++){
          const theta=tau*j/size,a=320+157*sin(theta),b=200-157*cos(theta);
          const col=j===A[0]?cyan:D[0]&&j===B[0]?gold:slate;
          disc(a,b,14,col);text(j,a,b+5,col===slate?white:ink,14,"center");
          if(j===A[0]||D[0]&&j===B[0])line(a,b,320+116*sin(theta),200-116*cos(theta),col,4);
        }
        text("WRITE "+A[0],320,184,cyan,21,"center");
        text(D[0]?"READ "+B[0]:"OUTSIDE",320,224,gold,21,"center");break;
      }
      for(let i=0;i<256;i++){
        const a=33+(i&31)*18,b=102+(i>>5)*27;
        let c=slate;
        if(n===56)c=i<32?(D[i]?leaf:coral):i>=x*4&&i<x*4+B[0]?cyan:slate;
        if(n===26)c=((i-A[0])&255)<8?(i>>3===B[0]?cyan:gold):slate;
        if(n===75)c=i>=A[0]&&i<B[0]?gold:i===B[0]?leaf:slate;
        if(n===116)c=i>=A[0]&&i<A[0]+y+1?(i>>5===C[0]?cyan:gold):slate;
        rect(a,b,i%8===7?12:16,24,c);
      }
      for(let j=0;j<4;j++){
        text((names||[])[j]||"ABCD"[j],36+j*152,49,ice,17);
        text("0x"+hex(channels[j][0]),36+j*152,81,j===3?gold:cyan,24);
      }
      for(let j=0;j<32;j++)rect(33+j*18,330,16,12,channels[n===56?3:2][j]?gold:blue);
      break;
    }
    case 32:case 125:case 129:case 131:case 132:case 138:{
      const labels=names||["A","B","C","D"],idx=n===138?2:n===132?2:1;
      const banks=n===129?4:n===125||n===131||n===132?2:n===138?16:32;
      const addr=(i)=>channels[idx][i]%banks,loc=k=>63+(k+.5)*(300/banks);
      for(let j=0;j<3;j++)text(labels[[0,idx,n===138?1:3][j]],104+j*216,37,[cyan,gold,leaf][j],18,"center");
      for(let i=15;i>=0;i--){
        const a=64+i*19,b=loc(addr(i)),d=channels[n===138?1:3][i],col=!i?white:n===138&&D[i]?coral:hue(174+addr(i)*39,70,54);
        text(hex(A[i]),66,a+5,ice,15);
        path([[100,a],[158,a],[267,b],[369,b],[477,a],[514,a]],col,!i?3:1.4);
        rect(275,b-3,86,6,col);text(hex(d),526,a+5,col,15);
      }
      for(let j=0;j<banks;j++){
        const v=loc(j);disc(320,v,banks>16?4:9,j===addr(0)?white:blue);
        if(banks<17)text(j,320,v+4,ink,12,"center");
      }break;
    }
    case 92:case 99:{
      const op=n===92?"×":"min";
      for(let k=0;k<6;k++){
        const b=46+k*61;
        for(let j=0;j<2;j++){
          const a=74+j*132;
          rect(a-44,b-22,88,42,slate);text(hex(channels[j][k]),a,b+8,j?gold:cyan,23,"center");
          for(let h=0;h<2;h++)path([[a+44,b-9+18*h],[250,b-9+18*h],[318,b-22+42*h],[396+134*h,b-22+42*h],[396+134*h,b]],h?gold:cyan,1.8);
        }
        text("+",372,b+8,cyan);text(op,488,b+8,gold,17,"center");text(hex(C[k]),429,b+8,ice,22,"center");text(hex(D[k]),565,b+8,ice,22,"center");
      }break;
    }
    case 97:{
      for(let j=0;j<3;j++){
        const u=170+j*150,v=channels[[0,2,1][j]][0];
        rect(u-57,42,114,77,hue(181+v*.27,66,23+v*.22));
        text(v,u,90,ice,25,"center");
        arrow(u,128,320+(j-1)*37,190,v===D[0]?gold:slate);
        text(["LEFT","CORNER","ABOVE"][j],u,32,white,17,"center");
      }
      rect(210,202,220,54,slate);text("PREDICT  "+D[0],320,238,gold,24,"center");
      for(let i=0;i<64;i++){
        rect(32+9*i,375,8,-(D[i]*.36+6),D[i]===A[i]?cyan:D[i]===B[i]?gold:lilac);
      }break;
    }
    case 108:{
      const levels=new Map();
      for(let i=0;i<32;i++)levels.set(A[i],i);
      for(let j=0;j<levels.size;j++){
        const k=levels.get(j),w=450/B[k],b=28+j*343/levels.size;
        for(let h=0;h<B[k];h++){
          const a=23+w*(h+.5),c=h<C[k]?coral:cyan;
          if(j>0)line(a,b,23+(Math.floor(h/2)+.5)*w*2,b-343/levels.size,slate,2);
          disc(a,b,Math.min(10,w*.4),c);
        }
        if(A[0]===j){
          arrow(478,b,502,b,gold);
          rect(506,b-17,124,31,slate);
        }
        text(D[k]+" open",514,b+6,A[0]===j?gold:ice,18);
      }
      text("RESERVED",34,381,coral,16);text("FREE",178,381,cyan,16);break;
    }
    case 101:{
      for(let i=0;i<32;i++){
        const k=A[i],a=40+70*(k%8),b=120+64*(k>>3);
        rect(a,b,64,50,C[i]===0?slate:C[i]===1?cyan:gold);
        text(B[i],a+32,b+32,C[i]?ink:ice,20,"center");
        if(!i){g.strokeStyle=white;g.lineWidth=3;g.strokeRect(a-2,b-2,68,54)}
        if(D[i])rect(a+61,b-4,5,58,coral);
      }
      text("SEARCH  "+x*7,44,54,ice,23);text("BELOW",312,54,cyan,19);text("AT OR ABOVE",426,54,gold,19);
      for(let j=0;j<32;j++)rect(40+j*17.5,75,14,12,j===A[0]?white:j<=y?blue:slate);break;
    }
    case 136:{
      for(let j=0;j<2;j++){
        const b=88+j*179,c=j?gold:cyan;
        text("QUEUE "+(j?"B":"A"),42,b-31,c,20);
        for(let k=0;k<=(j?y:x);k++)rect(43+k*11,b,9,52,B[0]===j&&C[0]===k?white:c);
        arrow(412,b+23,507,204,c);
      }
      for(let j=0;j<16;j++)rect(524,37+j*21,74,18,B[j]?gold:cyan);
      text("OUT",535,26,ice,16);break;
    }
    case 128:case 112:{
      const labels=names||["A","B","C","D"];
      for(let k=0;k<3;k++){
        const a=82+k*194,v=channels[k][0],h=n===128?64:32;
        text(labels[k],a+42,46,ice,18,"center");
        for(let i=0;i<h;i++)rect(a,287-206*i/h,84,156/h,i<v?[cyan,gold,leaf][k]:slate);
        text(v,a+42,324,white,20,"center");
        if(k<2)arrow(a+105,177,a+166,177,blue);
      }
      text(labels[3],18,374,coral,16);
      for(let j=0;j<32;j++)rect(113+j*15,353,12,26,D[j]?coral:slate);break;
    }
    case 100:{
      const labels=names||["A","B","C","D"];
      for(let j=0;j<4;j++)text(labels[j],94+151*j,47,[cyan,gold,leaf,lilac][j],18,"center");
      const peaks=channels.map(v=>Math.max(1,...v));
      for(let i=0;i<32;i++){
        const b=68+9.5*i;
        for(let j=0;j<4;j++){
          const v=channels[j],max=peaks[j];
          let c=[cyan,gold,leaf,lilac][j];
          if(!C[i])c=slate;
          rect(31+j*151,b,124,7,"#132a43");
          rect(31+j*151,b,2+122*v[i]/max,7,c);
        }
      }
      break;
    }
    case 113:{
      for(let i=0;i<256;i++){
        const a=67+34*B[i],b=20+23*A[i],v=C[i];
        rect(a-15,b-15,32,22,v===0?gold:B[i]===15?blue:slate);
        text(String.fromCharCode(D[i]),a,b+2,v===0?ink:ice,17,"center");
      }break;
    }
    case 74:case 93:case 95:case 98:case 102:case 105:case 111:case 114:case 115:case 135:{
      // Annotated stream. A block boundary, context or copy origin determines its colour.
      const labels=names||["A","B","C","D"];
      for(let j=0;j<4;j++){
        const a=30+151*j;
        text(labels[j],a,40,ice,17);text("0x"+hex(channels[j][0]),a,72,[cyan,gold,lilac,leaf][j],24);
      }
      for(let i=0;i<96;i++){
        const a=32+i%12*48,b=96+Math.floor(i/12)*36;
        let value=hex(D[i]),k=C[i];
        if(n===93){value=A[i]>y?"·":D[i]?"=":"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[C[i]];k=D[i]?3:A[i]>>2}
        if(n===95){value=C[i]?"LF":String.fromCharCode(B[i]);k=C[i]?3:D[i]?1:0}
        if(n===74)k=Math.min(3,A[i]);
        if(n===102)k=D[i];
        if(n===105)value=String.fromCharCode(D[i]);
        if(n===111){k=C[i]===16?2:0;value=String(C[i])}
        if(n===115||n===135)value=hex(B[i]);
        if(n===98)value=String(D[i]);
        const c=[slate,"#425881","#147078","#934546","#79559d"][k%5];
        rect(a,b,45,32,c);text(value,a+22,b+22,white,17,"center");
        if((n===102&&!C[i])||((n===135||n===115)&&D[i])||(n===114&&C[i]===C[0]))rect(a,b,45,4,gold);
      }break;
    }
    case 117:case 118:{
      paper();
      if(n===117){
        for(const u of [x*4,131+y*4])line(44+2.16*u,15,44+2.16*u,385,gold,2);
        for(let i=1;i<40;i++){
          const a=44+2.16*D[i],b=25+1.36*B[i];
          line(44+2.16*D[i-1],25+1.36*B[i-1],a,b,C[i]?cyan:blue,2);
          disc(a,b,4,C[i]?white:gold);
          if(!C[i])line(a,b,44+2.16*A[i],b,"#62495e",1);
        }
      }else{
        rect(29,21,580,356,"#eeead9");
        for(let i=0;i<256;i++){
          const a=36+C[i]*2.16,b=26+D[i]*1.46;
          rect(a,b,7+x*.22,4+x*.16,A[i]===0||B[i]===15?coral:B[i]%4?slate:blue);
        }
      }break;
    }
    case 119:case 121:case 139:{
      const labels=names||["A","B","C","D"];
      for(let j=0;j<4;j++){
        const a=23+j*151,c=n===139?ice:[cyan,gold,lilac,leaf][j];
        text(labels[j],a+69,45,c,18,"center");
        for(let i=0;i<256;i++)for(let k=0;k<8;k++){
          const b=71+(i>>2)*4.65;
          rect(a+((i&3)*8+k)*4.35,b,4.4,4.7,channels[j][i]&(128>>k)?c:slate);
        }
      }break;
    }
    case 144:{
      sky();skyline(t,391,.82,ink,"#66466d");
      for(let i=0;i<15;i++){
        const pts=[i,i+16,i+1,i+17].map(k=>[2.5*A[k]+12,1.95*B[k]]);
        path([pts[0],pts[1],pts[3],pts[2]],slate,1,true);
        for(const [a,b] of [[0,1],[1,2],[0,2],[1,3]])line(...pts[a],...pts[b],a===1&&b===2?gold:ice,4);
        disc(...pts[0],6,cyan);disc(...pts[1],6,coral);
      }break;
    }
    default:throw new Error("Unregistered system study "+n);
  }
  g.restore();
};
