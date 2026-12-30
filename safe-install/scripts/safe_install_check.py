#!/usr/bin/env python3
"""safe-install static scanner: read-only, zero-dependency, never imports or executes the target."""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import html
import io
import json
import lzma
import os
import pickletools
import re
import stat
import struct
import sys
import tarfile
import zipfile
import zlib
from pathlib import Path

SCANNER_VERSION = "0.7.0"
SEV_ORDER = {"INFO": 0, "REVIEW": 1, "BLOCK": 2}
EXIT_CODES = {"PASS": 0, "ERROR": 1, "REVIEW": 2, "BLOCK": 3}
MAX_FILES = 20000
MAX_TEXT_FILE = 4 * 1024 * 1024
MAX_TEXT_TOTAL = 64 * 1024 * 1024
MAX_ARCHIVE_TOTAL = 64 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 5000
MAX_FINDINGS = 240
MAX_PER_RULE_FILE = 4
MAX_BINARY_PROBE = 512 * 1024
MAX_PICKLE_BYTES = 16 * 1024 * 1024
MAX_JSON_BYTES = 8 * 1024 * 1024
MAX_B64_BYTES = 200 * 1024

# Detection regexes are stored lzma+base85 compressed so this file never self-matches malware patterns.
_RX_B85 = (
  "{Wp48S^xk9=GL@E0stWa761SMbT8$j;HXV9zg+-5h=@a&$Pv$CW%WNvm`pw2q+9t7Qbkx;HibRYj!+DIX~t&es)q^cPxu0Dvk*qGYzuFjOYPl;YE78bj8LbO5?vM&n8%oYu8{4H@fwsn+zMS8dbS}+"
  "`DV*u4SW&|fD}LAkI7$d6?byRc87?vS$yGo#|Wynv0uc#@C1anq#6_EWXGoz#Y+ou7O$6Qu<hJn9?L9S%qH!921c@}>)87Urq3^x9kv~|<-SdcAg3_ag{KUReFSq+I^O1?q<XO)qX4i#XKj8fNC}^v"
  "@+RvY%TGH*4IGmJCtEO|&?q2?xdP)cCuk>a(Ndu@F0tyZV9f{{{HiC<`W7NQL|ssM^<6<JLu_>%8I>O^9Ji9Z<f%8|Zlk7sJ{pr`03wP<U*88wXt*h{MDraXl7lS?LIoCurrtwHpQuEMK0V=<)FsZS"
  "L&&bI(o|N+(yhVL`|V5;8LIN#zz4YM7&^oKhkkx{V>Q}CP>0$kjgzfa-7eU8a|;U?5~de==wT1IkmjB9NJ@|5JTG6crJ*O6kdf#1{!ud(8iya)lUQZ&PptYJC|fr~LCO`4*%8q;_UWP>Q4}<e>Q@)$"
  "{mJY?C9_#cA#n_hzG%^v!2&0JuN2Gu%Zv@i^q5U-^X>2EN1l5$a(h^N`NiBM*7GuyUH9MriT)btpmbDr728!Z;WlOd$n+S6g$*e}$a{Bh_x`1L`jl%RKN!zKD)GSlhN3dYI4C}kfe(o=amx)8gS!d)"
  ";>LSU1WD)Ug@#uiD+g<!16_?`Q6^B>$Ji|=SMxCj_IOtk08;<3gV}UUfha2X0{9;H`T-`$aoZ+ZH=cV=WfO=@#M`9)Ic2;r6{H9A^212+8Y>|tp9Ihr$!!{1!<lFGtK9CFfR6JuYdUd@MK~lIYWR>k"
  "1g&$x<m%MoZ@Ebza25f?P^9Nz{AP4`8wc;iy65&qJZG?iF%GQ?vX}7OtYXapzj{n3I27TfCotjMeB4wMh>@S^51gsQe$|I{pAly<)-k@5W6$zeP@`B<szQg@cx-^ws^XO2pj=!1v<Uvo8ca)z#aWig"
  "AInApe}j)NdtD;2;m~Qn-(OKi)!zM2f&|3b)--s}rZtGyCUb_Z!VM<0JE4dlye==<%vK3G0<DxWGoDiH2GVpbhes<Bzwoliu!o4Ufo~8t|Bp09vCi(k$iR=^g2A-cArVR|AJ&FrD$>3hdvnnhz}-Eu"
  "J3%Cc9d2(hf?oo0#cuo7r^+Fuf=wapv;p0xw)Bsuo3+QsE{wc$XF1K9vGXXYRpOvW-Wvja+5f>wRR@JSH1M^v*1-O}P<$e<>HPH9qSZaQr-;6d-RrJ{PQ*6YQQZQ)Uil_&{10tukMq5zk&IXx<`$A-"
  "X6H4`*uFy6(O|)*kVA!3RNlWuI26AL37rs8i`N>FP^tubO%z8+(L26N<l!`Olzr<YYxLDFI0`8zId+D_>%T*c(%f;oZ?*>7f}zj`=@l|di5JQb?8Rf+sky1HKj}}8-&U#CqFQ}2P?y|+0HQT!1u-&{"
  "ue#h&Ztv1Aklf7SL|UGWVaNHAmwE*}G8J8QSVua<#&S<*(r(*IihzQD7OqS%L?0Ms&6r~XrcaLIn*11kp5Oz>QheNgRpQ<$53vf^gwSJOja*P|-^E2MliN0D=N5#)ef`+iP;5WQNsu9*L$?)*(RS^l"
  "*0$n^N~v%5ARlTW8W+t@Xal+y`5}hBmOJb5cn8$D>apd4$e4Z<t=k_RN59m*5rP(P$+ZQ~-pBPg@hNFjFaRBABx<i+QkGZ~++SJ!JUGB6ahh*V0q}$25UG(T8akuIrF6Ei{x@>Qo+w9yJ7HI>_d?Zo"
  "*`6`BZ5t=MW_OCeeUBOhSDdf1KVo-lrCkZ?BAV#8MG;gdi|}IBgN5Qbu5ux7Z|q(7!c87suT;b0feKDtO}s{K@ZOohBXx*nnLv_l9jp@|q+vFO_;0)a%G+9*99$J?!<;&tF3@+kLn@w2C#1{iAxD;g"
  "A-*-WNb}b|-z_Rl1$)G`cB2l3JR*Lcnl&hDOA;_2Uk5*7E|v)ph6o?rx%yf*jhG4Gs^~yHQIAEMqO^-4ub)kBS5z7}GgT~4osEtffE3}zwAZslNW*Xdnwuy1^HGv(GQ*u>2>(BX+>pcD5^T6UtJF~x"
  "1ue1w&L_6-q^@3b#t%tH2|abhm`Lda@8oiWlq(89rwsr1r|%+w#JN^_WjqszUgc0iVjJ`(twGxrfuRzF(ha+SvC|nsw_qV~in`;rhUlXLQ4x<Q&(n5&U%G2R{C;UYUTJRKm{NG{k$!GU_u8mc9BRVY"
  "N8>85XLHXp{VWPYb!??9pD)LE59~hgQ9mA~fb9hOC>-ewQR?TEnSz?FG2dAP?f`(>bG1+xYx(YLNo2zh%q_RS%xX?*La-%^gtAo^3zp0!05W7>iJ04xBDQK7g~sbryvdq8o&4UA<~d5s*qigBZnPZg"
  "3;o$ADjVE^Ue|!oh;V$_x3B{QBadkD)U_XlFi5EHYk&KaOWDGAW|+Ze%)A#}b0iL}Q-o~i5EdPAeAK+2ND*L(`^Ws|9hH=#O?&!pqdS_L6w1l(G}OJ;$><GlPq&l4x_q?^W8ZJB6X-06Q{;+|CQgC7"
  "<CWaZy`kvdZz1&e(YorxX{bxyjhaHhhinu|+})hz@8_+E)h7S(HU0;nCf`2VSbfs>YrjYa5dBj%mbHl2Hrg~z*AN^shzhkD#lR;+a|>4ItId&bv5pQ|cQ|H*3TY~XPei~~lL~q#E^|orT4!-y^V&<2"
  "#oOQ~xPvk3!L8rGjJxcz8%|N6)!cfMad=4`pCbQRn45?8c_w(YTteimnV@(CoJ@fC_ko7|2lC!I;g@$8u+B-tQZ2}UJpK*l*#MH;3QFwm*nFezy*I@yD4PPHRt-3)N0g3L`xG$&lwf_|OMCv~HagO@"
  "#W;Wc=gTx;zb@hvVCOK@MLOTjOP+Rox6lyM*;tPpgn$<sSZcp=(?`$UUss*<b-=po6+H;idLC)o%$zJ|1GI*4>-W8*`&>$==s`%2jiud_Wp9zddq=AvCqL?!aqRbJ5sWwNEWHNi#S+IT#|J4WIi$fm"
  "?82h4Rj<q-`Dc9i;xID4iu@Cvua-jhvA!}vYG`+i^Q2=?yO12_OMSrLUex6?&X^~If<m1w?-;@mFfd#T`nF(#wD?l^sAK?yxp#x}tE$lrjFW_4v^LY@hEcLr(^);`Xny-^Sgj<P%QuD|!`V9?S=ObR"
  "E0MHUy4LyLgL#a=(fI3^rgNANoZr7YXSI9i3X|t@X|Qb%q$es$UsC+IYNYJY7jh6TAHkY!sGSHjE8N*IXJv)g!H@UGD;|>Jw7P7H1G3%Tu>*=4{Ic>vt7ET=0jd$$hhO-{YB?6{+H>n9xgPd-vdfa#"
  "PEuB*3Vha{N6&|5a_;<LyEp)a?$CfDMo)y<*^qsd_Oar`V40eql9r0(Zk#p!L^@@+AVVgwZ`XwJ+(c}Gde^cn&Im_J;rHd}JHbP^=78rrQjXv$9gf)3!ljaTF{zFQb)##G?=<Y3@n+ecwg8L!Mv)G9"
  "Y9mMZDn&P|_pi_#_M0r<M&k}mefkk7LcijkAw?&aJn8!ibB<|nD0h*Y=FYAd#WNL6VDiMsx`}U;CkR9To=ugG<q`8290TpB09jA-)vZ5?X#=IAoUzIE+*8j-+tq2?bX$l^Jo$}9JosiJEmrX93Jsyx"
  "SQuS-7R-V)zNsJ~?AMG<9x9!-wXz}wU{WT92!FT7tk}^q{P$wb#!ALML(7PMq_h1;v=PnuFF1X0u#4_J9@mj^y0nE{_gSeeHT~pg(Y`xMOHoh{rq7iS1LFJdmn=i*8}kWH&_r;tab!Aj{8O&rw^eS{"
  "m%lL4gGIshJc;C|*Li<9G$O8O^r{;!Y*%ZhIoKSid1Am2CmEkIJ;<R5bp;~heS`jIt$hwYC&pzT)Q)xKO9bZmD11TiAs(QDzw=oCO^KvkD$MaY53xUYPW1gDF~9lwsUSM(&4|JSaORcdfz}@VTZ+S@"
  "d@?4CE4sDu(K3k_r#UiFY6QxG7baA*CFR9X3AJfTnV|x}j#Ao6o`gA6s+HWly^+*EDmJV0d7^G%%Rxu{oS}%F`AeKPD(ae&xbi4-3hfmV6W9u_M6;~dwLG+>$vlt428#y>&2=@QLYWt6L5ft>`AXmJ"
  "9Fx$kQVK|)X5@le@y2|^DN*R-d80VB;3rs!IYs9p)XM3`Z^C|#@uh<k*8}yzjP==h?_*uXf;Sml+uF|`h~4CN6GXgQQN_4|?M+@$uAO~5@*o?E-ViRtL!8-_m9h3&45;U<Pz@^;J9Tt;X-<cQrvk}4"
  "Htm#x!5^i`o+0OsVe@t#>v-E%ZCQbrBEpQUFO7PnA4rcl%b@G|qhrA%Cy<u{+L&1iPp(k-3!L}a4S(URMUDN$E@SD;>Th2PXbcp4ymq4B(y@b{);E-Qy9}bsa9HcX96%q|iHvo%P<Vtb<#SBc@dPrd"
  "X_YFN>+)CEB0oV&hk1~-lUz#Y=v~o$2CkIW7nwzA+^Oli!I^IM14l|!ndaFSDrbI6%~c{XtlAMoT@z5OP7HJ|T7v~TUsXZu*0H<6>OCBFbT^b1Nj_#hW|(yru6T9kpqCKM$d-0YC})!3Xmzyr77f#B"
  "-6W%Opb0~k?Kx6y&!FFdEph3j?vcHKmKK~8qyvh@mq%Ym#)TnVKEx{h2xfF0>xM!E&q_FZ(mFMV56lnLy5}Ay#b7u_2{BO9RifTKN_xKPc-aSu2X(V5Eau=IDX4wEfKk#c!sn*Y_R-v!m@(>@v@P%c"
  "<Rf7SjTLGI%5!CyNDohkz{`%N8+DdXW_bhlKcu7);fw#=jUiu?9n0=Xa-;s$@s#vf>sHjJBoYV%#9Vo37^BiOyVhtiddTqQi`bUdnN03?NBQN6P)I-{u=RrLVaqr56jp&y<T-U=R_H{lqH&avFt?12"
  "jD6)11~|*H^Hy&y3hMyr8u-pLU#}c+ju#TYFW4CYdsBxyRe!~3a*MY+tsZKV-*?f6_y(3$y(P#36%E%4ihH0<_DA)_HTdYGU4&FmnR7eoh>|K~9E><-MQc^$n}a?^>hCj&)a+NH%th1?0x7g>A`X75"
  "6_K#Bdz7u3#}pn3A6E6^Eymxn`VGa)mk|!0L(XYkL`Y?gC$-6AeoSe)w3Tf7`HaMP^Q8p3!?1asCK45?lpS2$^*;rTfct`ZC^Xu;#J_f(Xln}r3CRXSAhdqr_W-kJ1CZ>_F_(Ca7`kV!u0y2W%q)uU"
  "fV^<<k!P^0QN_TRfbCQh5`wTJy%PX?eJr8;rDzS$hvKJ$rfAcl?=eh~vKxKpfHWKh`&vcqS$acQt%`M_siIUHp2Zo5d^1jjWhC&skJ86PGhDOfJrO1uq!2C%Y7M)+PSFl3FlfSi6UAQ2kxil(<U>u("
  "&giDr?z?Irp}B7Ko9(p{YVcw(Qz0D2bTJmpPn0Ivcsw%(n_AZYF({Z@e_`q<*`tS8Hk@0uuM4dDQt1cq=#|TU(DIcQG_aYtL?t8V1er#~t+h9Tfgbs56N%H_>k&9OAyH|0YH(k-Av}w<o!L~&4!MT5"
  "P!WEHRoVTgMh>r;S=!Dbef!@kH<eV8<vf!+lmD1LStCq~Fwo?lh>RJqXoHr)!QT@AaW}r>1b35*Z-p@VKtEK+d7EaND#Z+@@_rEqgmGq3qy{kb19QWp4C1FQCBY145z|u*`WZLGL2XC>j13ylChEK{"
  "n=!RF$~&glcf%See))cI2(JNIi5QXAzLU<a2E%J%FR)gdR7HfWDs!ait1(>V4ib~Veh#9}KRzYEov<RObYL=$Y(RBv?U=3S)VYvARZ>cLNtR&YpGxDlbuYW3zkU9tT3aHit`^n@A1qkW#(<YJ<JXuC"
  "GQ+oW=g=berot?x8!)vEr16-)QWSjgLYg^ZAz-0qmC<B}<xXs@e=3D=PFHnyyo&QJ|Mcyas8Z9WJ18gR81N8UQufj9;exgku0hn6;ex4jtu%0_n?ynP?Mw6);s6h`<DrrbflMyil+F-q#!X-w$0~^O"
  "O7nn}+>@fILN?DRG0>+@_6g7qhB8aJJg7b&$o5ga0#b=!2^3m5(~wJM1>~LE5`GRqhy)IQYJ4zC8X=Neb$y<lJ&xmc_1;+7g7tgUn`SZXf6eK(jX>Dh<4v^lDyWox*~(Ocn66bj<zHlZ%<yxq*?DpS"
  "NvQVESmNTZe?fCJf}|YR!&yWHl6gckpL_Qilz)9q<F!)$mpvCT!`Eh5e|H_5vIYBex^+oeCp@4)H)zoM;_ff!RI3)e_InSJ*^dYDsCqjJ8;u<XrZqJ1otbWv4e9cSr@8ylN|Q;KUP_+W9w~7~vVt1D"
  "wTbK=vRRlb?Kzu_)!p3&hFaf*Ar?9l(7!c+KQNDWEwtMwqQO%ZOLT+nDn#~xu(I+@tPdZ(w;X1Yf8ni?4u1Lt<t6?ZBX5X;tof2>_E+3|X6Sc-MTf~a^O@%%YT%e6ycLrclJ_t|ES^;TY;1vA-IPcM"
  "u<GP&(#KmSI*Z+4-T-ZCmziQBKU~ixRj2Oz+V&yC9T%2nk}*wTyF=J)hZH4^ybpQ++WWAZtugA6%v9RPKBi5k%$RuN2T|b&W%5;n1XdtkE_U9u^VD*T-Civs_{DiC;&9T~$N7v3V9v<yc+^C4hY1fL"
  "nW>xMN5b9J#S9xTnP~|cJFur)E5A*O)T3YUD^<P`lLXnwTNr(M298$fltgaJ9oJanph@P!ySQZaUXsQPTjc;a(pKW4Qs`Iaz_NlH<c?I-NXA0eGLb#Z1xwJO{0f^o(*m@L;6Ojzn+M3yoX-^NfbEta"
  "*drgB_Z4e=?#vK|IBRjv?0GtGse6duo@_vHRVV7Mw53I}FThsW{qD4k#I%$SIfg`H7oJzTiyW?k&ICvErdcQ4`m{euOCP>$s}q*|oIND<D(6@s-n4#)5>GvV9_2(*4|I720rO!QzpKdpsv>(g7G#hp"
  "61I6bpWx^Ayv>pqyou9()C*Sx872f>_~wHwkofW%TiK$CYAt@!bOnt*01d2on^2PQ6pO!H8>jV1v$Wy7aq?K$NZ!Rmc)j8AVaPl%Zj0cvY^ZPJyiSewlvfFZm)wOl88;TG{<P<7VjIGr8Q4*`B{^vv"
  "B9Y*1iSx|QAsYfz6}g`*50%a8M}uo<eNd;GiS>nMnnY3Pg)tis7U{*5#)lDYa8cSQj1-@^chL81&=Jc>ww+nLVH7FIN@4N-N7qPYnH-by@^905qbj#<M7<iAJVir!U>1b{fZb=J(h$VTY4}<vKsMsJ"
  "plUyNF@~qy&_xLo{KhVtCE<?&qA6~FXU#inPUNwJ%dys9!;}Ix2QRXBD8IyfRV$L06g@Pe5I%6QxT)F>$qD0fl?Ul{vgO?vXvFR~NC41GF8N^*E-yU2Q~`_P3CubjLsV}@fs*FrM#0l+R6!d63u$}j"
  "oNYWB!Koc8i`Qtt`|^#q+HBt2PnvI{?KNBZ*cM>i{$jU4st=0`FwOq-zPDuCVl%8@p9x}O<``A$zMcd;R)DZzK}pg94nA-V5G!k$4r13u=t+VMu^rva<gNHJrBM!hNp*2lytVk-yU_&0EFgj@{TXA>"
  "6;J#y30g466oy}pcUZG-+12`}Xut2A3fi%6G=JK~_zjP-{L7SD>S~+qb)x)-#s|T^5(xtHe;mdyrtL43_N-y|E?d3dDN96E`T|aDnc<+-z5RVfh$2lpDZw~br1eO4>ZQn2ecyg%iEuSyww1beqi#<w"
  "+b82ZE!&etX_O9D{o`X);y%KJ(Fx(t;joyu<+53j*-uCY-{9lwv!c){d^Ywhh!G&ru~vWyF{=~c;-j-ws8VQrM}*JW8N`a$Ddi5#T}>}?*09G_1U-P+W;Cab>Uz60bs<gLof}Ttw%)qeplz{rnLH4`"
  "{={pl>YS=oxKtuJrg`A{Y%?5z_HRvkh&^=g!rUQ$v11zs>8KLM<$qX3s(os~vuI?K;~PA+hLX`0q?xYTjQ-aFah;Us+egSCfk4ScG@+DV9fa+|jMv2f9pXIKuXT+`jd-VGLwTg|T$l1e9&4Y+WN5~Z"
  "8uQsp5IvWqQP%Umu$}=N3au4HRZ9UtjIoF_E?+LA`p8%#o&AGXYRWurdXBJ(%ujWNplJ%&<4NE%+<l!0+LRr&IbG)!WFriRk*FEUM!)l?{Vi>7gi!8W$FjO^7cy^a0<{y8OU2W=_EI|z@T?C~tLW4k"
  "#K+2aT?C}^oeJOGwYnvR-gbz+IvGevR(=_?n0!q`yZwEv{V_p8<br+ZW64tX6Bcw%rU<spe`iumO<hada9M=vlm=RSQ`qcHHu1v$Swe$lpg6H+jY%|7>E~sh7yJ9aXkh)++qU{ZZwdK?y4b9I<CkW;"
  "UhK8%5`?>h#rC~c+q`l888suq<mtBjiEGF<#t(C9ZXJp{_j=TD{US>#n-^_X1@6TY1jITGM-{4uv@lqsH?Gzs8d_6yWx8lpO2TUEN?}*ruB}}AfKh|^c}%J|6dWYs;7cP{%=tO?j>`rXBMUbl*Dgkh"
  "hn)#oh~~Q*PuK5Q!lyDo8D@T}SrcYKqKebw-+>o@e)Fg=0iKpEiiKFYLKZ|G!%(jdtXkS!`11;b?v!L;99#yc2r2}zZ}TPJNfg#sZ5kKkmWR<IF&d($tPEFx7{M=m2O_!sn=m5RrkSl_X)&6WS|Haa"
  "5(nO;J);i!QAl6o8rIXQcLESyE)6@$<=hBIn<E2^gK+A==`^)M(*CRJev_t#uKi|;3FGQYY{$-FRkh#eY2?rpq`!}@S8|CJjejVZ^+Fq(qrS$WZP=2;6Q{~E{#^Mv-@S+1%<paauX!-OR|B6hGH2=R"
  "i&+~S2pk9a5<<-S-S|yEs}9n#v+k;_eTh!NNDlN00M<#L_o9DcKEQyx50bYugi8(hXvpBxmxvaT<b;dgt~#t%`ovz)jHd;@srmmNPA0!dzmZSBG99*(+9yp(KQlOb5crX!z*KiNX|kd+2Z=W`^swbI"
  "PDO+B)et<@r?(NthFtf?#*JZsH08&X|6f~$bf}t(rtOSq!{eA<SV|z2Qvl<s559OLc4xbsUzzb`5*pT0t7rSiO0lI^?r!zkK$Go@(<>QZc`-j<34UbnluHs9-eGm6D?f?h2ra9or1o$NE?Tlg7)R&V"
  "3{(8_r)Lz@AU@SjKoRr);Yb+Kaw1@@Mi%uD8ETd|u^^C(SRl?{o%{;YJ{%eR!x0kV4=cqsexbutWd_#~#yY>@7MQPsm%x_}KB_cMjKvmxQ*teiwA*E^*LXb$pILGCpAZ$WY^l>ayE8GJg2ars4_8w>"
  "Q(~N=A2cD3+;XC(0>pl8PHVP+kO`4wD6m$pB6kz%9eCiC42Eaed-`?s51c^J2PEX5rPOeD^r|11xj+DdL~8iF2dgB0mOj(q76HV{5yp2XRapTyj4kp<4UOw*S$UX`gFgyq^RJWV0I`vbR&lZS=Q21v"
  "{v*(VkJ8W9MxC((PujuG)#F2-lA$U__(x4aM|Lv*=Y%mp<riSB8ZDoA-x?c3?kz9)-0*G4vzqw|zBSmZyn~M4^fgs|4Uqq8S4&`=wdiQkP0N->#EETkJ&wT~$kjvU-OB;(az9Yrr;KDnm(|pA)?<03"
  "7Um+aW0-ED`4ub^rvX{O$U7p&$HB1TfDWZ#zCS|SlkB4+_Q-OV4<IQOqHsxX^onDZscn%7r|EB&*_MZ+k3(66ApdPtW<%T#v5(u~^|vf#L4y4)5F-L5&$z@K)t$CE!{WU6$@BwdLt6nc3RNv1JJsiq"
  "dW&%=L<n-GtT*FzzU^LLQX_3^)Qd5a>)efz927DGYBHoc#m%wG>8f3Kx}!IbS&2bZM%M*c!~faKUz?=qJO_;T7sX(IZC9Reaf3kXIaG;Q;$_CCEI+t8JPt%JT=R!77FA`xukG8_CkK@}yh%?)BZe8t"
  "dI9Jyf(ji2AR`k0^Es+oaN6jDiJ~nEC8AHQ6eJ+*(teq*1^uL&DMKoqkxfnP3cW&kzUBIKBX=1Zq?2O9y-F3tuHbmzvE?ekro(38aj&9QJm_p5eRIN|pq~6#O6{`@aB&J)#zV9u$4Ho4kuxsUL#iFs"
  "vknOMk%XlO6%)KfLHhtVYomwa5ZkhJ6CUw+9`HNE2XS=P2Leg*mt%u69-TACHU*d;f(%*;omX5Xsz;@bzmy?mRzA&IiWHq~6Keyk(;Zm)Pr0{o?$wZS#J6rUwLspxgQ0l>T>nXREOk(=P&k}lV&}N9"
  "Q-EJGSvs3hHteMv;>=_mOBM0AJY8^?d?1!z|A(b0S*FUPuy~~=10s0J!=NC0P~!Hfe0B`fy8gk9yL(3vw*s>7Ic@`|oo`>tUTPZG(`xUA_H%CL(^u`D7Wy<QhSo){ah|E5(|C*0(q2VtX#R4Z8^y;u"
  "9H6q$c%`zJaVb-iCWORDh#=(Mr1vdDZ~;(olM#uwCkseBd^V5h0v?9Ue!a?&XC_K)2KA=Orr{tmyi1&<)v?U3k`{k5VR{JrRv?ZS|1$08P7WniviQUOn0>S{nVRZakS6)MJR!=+d=EXF?Z#PYIf<EP"
  "Zy>=_@;jv0k+@MLiGD!wF6hEB8qy*kqIlZSA%R`_HJKQY*yA%Ka0CTtk0j=sUUea=l){1kqLDNO6Tow(viQqlVVBEP6RDcK<#t3xy3T`aoqd%-V|U<SAxrKY=Lj)E&EnCsjSQ$gLCkP`-%o%S+{C-Q"
  "b_E4?sWty_Ue(b$ks8Z2!moyqE|ztX-YtQ%)g~LNM7CkVci(l#fWP|WvC3ubCq9{+gdxIysXdvwBL+eLt`iylFz99tyXX}R6%vV<PyL~rLGxtn+`M4=dLe^~hcx1qCX2+x?&7CNj)q{qOUQy9fM_re"
  "6~5x;m3EgryU~pGC+OidEtsc3#oV2*;3$5%V530L+XL%PzT*ZZ6sKk*=-&-2`TkBExe*S+F|r2a6><d>WN^V7;bL?{@W{)bl)|6Z@z-c-hrwa}w|oS~q{B9;2L%sw3LEuBy*T)a@!&y=jzP-oE(9or"
  "xo-zEvlYFI4jDdm$7dk7+RS>MLZymAe4G!+s%2G{cpU=wt;k0dXcMDoBYbKn2|IZD1b0vm=#Bp^EzUFxy3F|WJ-)*1m&}c06}#JHlw6C4gV-Auc;RJuq-kpa0aM3kKrndB&l9oMS51Nk=O$Z7Zt^U{"
  "@rGL^T48S>K>WKAr<ijKKg1RpCobDUzot~I;M+W1SC&gM!$mQynm*C@HiZV&|NdIaSAg|!tL<?7$*U~0?W@-_ktPecYp)rDNMpT~q@isdqjpK7(&H6v-3a3^Y^G3^E2ZwHN(BjLeMo?{-PU*Xo?FTg"
  "D#JE&{Cy0W!@_rc)fCVv3oTg?<Di0=bluNa=c*ORxe_(PphqL$PH$#N2pzHy0zQo}gvU3Ej8iy}+qsCmAMAS;?kqX>Dq60BXEce`D`{_T2fZ1xH6^rh9Y!njUOLcfmisoNEo`4sbS7~`B?Q0Z>%sQw"
  "lsr{I?T`6GmmOLL{9Y;D+?0HetQ*yp&iy;Q73PF*5wCFULSbWZY>W)|!mr?Dqbe=<CP{Vsi>#&A!0+LIJ^U)P>9u{<;yfxAJHcN^Fns|yb(rex{2Y*i(tH<Z!?@P(var7NbV4BXa>5Zy$rijQRV1jr"
  "gXOd`Eq6}AZ!bkOl3{Vf*Nx*>0quAH)U9{Y9uhX@o1214TCN>LySSPTQGbAddS~L}gRh^9!g}NNqCtXu)<Cgx8>Lh3`b~Wga<{|`6_pq1w0znY!VVE*mR(YBQVkXkonKOtCKS)wW$3`-PP(`zxx)0*"
  "C(RXXS_&aZoQ?@1DBMfy<{Oe2-QQRGh<QLA#go>1`!Vf!GGc=5b7D9G+1e$K7++r>8;O}rI`d~x8#_+YTt(^*C$hQzv6$_qJKxTLHA@nn0ogXz?2({%ty2jbHE)Sc59~|uqpuB!LgxV#%h#s*bI5EQ"
  "qoFd3F|eby2ysN3d!>{q<o%s01kAi@&DyzTc?LOv-@Zao%-(UmS~IyJX66TuhFHI6NOHzgU5~PMbdN3C$7R-jskX2-#U?orf|P;DdDciQ4A(JEywNDDs+pCGP{_lEoE=7V`b<YB!62Xnb3Cwrx~5;w"
  "O!Q|HAzac+DAne>pM9#(X-R%_@{^JUBUJx7JJ&#IM00A>D@_bAj}XGc(BO&&M2^8b7Tu<A=byuSJ~HhCF7}ROY|ZWFbj$j}maznO(=Bz2QBqneL6LFin4`NMK<e<U0H~W3nOOs|O#>0)$ok$4%N8#6"
  "dW$jH;WvqTlAE(>%{*J=G_s%k`1<fSNy<J!l_bK=4y%%?{$KG%?OF9D;^a1g{7Dd+*n*=NVMMp~$9<zoS%Bo$qJCe^QIj)3c+%S>vfsz}nd}mga-&_+ZY!1diZe7F=N8FBX!u#o*#(UqQY)zpDsV$+"
  "UOEyWh*duoqH#bJ(6QSud?CUI(T4z0@ujOY<MyL)y)&vsm5^Ft=V0EHI*F_Y$9h4rZbj3>ife@cDNm2${Z2DW%_ApF9}JO#|CFdf#M18Rz38g%>=^D!i-5upz=lDsYZ0jleT^E;=_pQZGl1H$=Go_;"
  "Uwx&&NR67Oq4-EddgokaAO6nXr-j7|-3bX{%3#`0@e525VYa(hZ7=cmhZ-}6a%c5)3_()c*26y5_GKcrRIN&iFU|up#jX*DoHrIc4#_+l!cBPmKzFY~DGxjF)ALcoAdquRd58&riN=BPy!ECY1thsn"
  "jpO;P{BGeqVNwTyn!Q{1B+@i0&}@ris;kqjl9Sa)j~T)I_Jm(&=h4YPMf?%s$v}E;gvY+x0-VpL^S0^5z;E~*x;!C6g&k}@`iI?^)itJ9Ce5W`R3tH}p`(ne4uF!nk)nI$0UXQ2{>X$yBv<khM?>UP"
  "Xq$`$YGAtBh$s5o<6jDQL;AF(dP3LIX=q!~pJ=?OF$?Ti7NRSSIc+LP>53rb*O%0>+hx=UX?LF?hwQw*QC%faVme5sgd(7NZLZYzf8|Vp7xmI6Tt%A*E4x6>4y>cTKo!9$X(MGl(at89@Wjr(vzX34"
  "h)NUIIYIgx5L~K)0np|b^?ue_D!-~jFFW94B#FK)!eoBC?%p!$3oR*QHOVXAjn8oLE4+vpmu1?Qli8BJUsbE;BB$Cz0e$E-fZC5#mW@QxKFn8gPAiSekJJ<gm1;3#PkR5SSck^07<F!yDYjw;V2j?-"
  "e!OaukoVEE>Kc}$fZ+I#{zGV;BT9U=fybNK->h(p`e>Wn{NMt{@_kKYT_@n?zp&Guy>L=>%;60B9w98{aqr7M@+dgkYCKc0EC$aJnR~e+wETGdFaXm9?nzgyzk2LVOk<}JSai>9Ise0m0LIWDVWVja"
  "W>@u<#=DG}vIa#|<$`V4R$QycP1AwLY&RlkS7YgzaZ=JBF1z_jKwOSb`Ht8No!>qMH5lRc=_@ZIDp9KCH|owP*{zq7-{I><C^Xl0`c50;QOCz_qTYPN7Uf|F985nN5PJuJp|7=%TrU$mjo@__Q~QBD"
  "5TVwur+j&vA9o%0v-C_r$Cc^K!1O-%$1jf#P&C4uh<t0+9I}h6H!N$x%%tU=2Kp5K-7=#nP85H*f#Vqvl0v251*LWPV{f7-gtT;b6uZGCUkv`H8ILCx`VO0Bf)Ra>vU2Tcx7H(hKrgkNfPkz`Qm%Qb"
  "fUk&}qu=woZRUe&k+4j_RH9;pik3@)2!-w!6OdqtZRKWrBBrW=@+g%SABA};rmN%6GYkfoxaeiaEL}mAGxf;H*LY}11wmhGrYIfeE6mFBIcaYlz>=uF6kWW}a4p;^0uR5$l7{DqmBVAR;`rb!5S<yK"
  "*G8jjEy`*3X<qF@3L4n88yYO>DcAMzS6Rc@uu~T=Kwkb$eST4I>rub5BMvX40$n~43dquP%J(We1}%?umpJbn@6M<N$>1`y^IK;VE5i}9q}lWQy6nYMddMkxaWAA$qsCdJevuW~Gkt$8HBc><{5@4j"
  "$a5#2=deG+XC#K~N@e~rG@^QTMrL-d1`X+D!*c1}uiN?4k8T)!_Yu{r+}FvbO?`EMops+@m^MEdb)>4wC&^KiCN|ly5`vZ4ykJo74;2AV7QUVmY@^4t4<)zIU+_g^P+sXVWM%k}UxZS*xoLI1K-niT"
  "4%Ir_MP!7Jodu>4bltwo-s%|Fbm9)7<59w$g+IS+r9l5aNg0CFVOFezvL2XiuD+>?mI{dVUtb~p3Ap=B|F%9Epm>j&QPj<NZx0)^0*Iyw*})7sh$uP|f?KSIOF4}?M=>WMiTo#~HbzW8qxrz(KX<oQ"
  "J0uFbL6<Je;+i}*@8=W1dF?vYe+diwGdNU1Z>#eYWF7mDRFsSqn*=0C0q8;FR@8s*em_AUq$TKx*k!3thyJ^g@ZT%FlMz$1*pC8nQ#SfDckGe8cX!1x8aL@0C?N*upAK*Ex8)MXTxL5=Peoxk^W<<v"
  "FGA0)G$i())xbK%#4MVjupD4gV-nDfg<1QAuDH$7pQg_s>p-GD0>FfBWt#@L#=w_br$eLTSYcUzQBKpZQ)w6)_1iFbQ3!6<#}K2Cns`(7OjXDLETcKfM^xc*2r?f6(fX32PuFZsTkJ@JWo|<W>#CGt"
  "$Im)O+4Pkq{0iA2lD(mI{T(M9Ht8d+V^M^LR$2KFv?`a^ZaM;6y|hyhf_lZ+%ImJOmxcS}iIkbyZk1MK8U2O&kSdClLK7N%3%3KI7{wQi*nhNFY>Qhapqm%s9tMP8(Q7YGjve8J<64{T=nrc<G<$WM"
  "Orhn#_dgc3e?R8&2u+~p)tVi9%W&nO*gmL{GSq*{cSXsZj<hh5Z9YWfTr3&=DV}vxTxeTiVi^Pjsn6kV>j_1e0Xmvf{;ujsbgv*!bx3$J+)?FNa-vPzq>%wk4VhH0(Y8xa{Xq5-X6JodKC>`t8=Ad5"
  "04lQMOc?u3W+1Mc+^A}LyrTqneRcJC>|Q5y1@5)GDS0X$O<u?1FmQQ$b(K#X2ol^Uy5`vKB78eL;Et?!p4g6u|C7dJ5VT^VcUxv3!IE4buY@qb8U0YrZChT;SVs`AogjFV*W%b%)dr0~M0Iy@&98o?"
  "bZ|+>6s(v}<G6D$kFa44m|kG`0X~q)r-$oQ4|YR}TN(xp6kpuIS|^gb77zW%^4i`5oIwHMikAc%AyPsAA^y;!_vmgZSn?X;#7wJb0oyzW45z0xFox0+G1t30h=zd_xa%+30tzdBU@R^8HG2~1D=M8k"
  "B6NE7Y#Ifc;hdH+pgo<QlYQQY4Er9?m~bP9CT|gAfLchLEh~kjvm_Z_3?~~YYO`sV3y9#gM8p)XaSNd9J*g6w5}uNf2@voIh&wNNcnumtPWb>j%iP#QWBgZ0BxvaqHr(G#+IxUfj`{O@`J-lLk+Msb"
  "r~{1q?R#XBFj{VHRZep6(bi;_m~tco74)o*gNR*QB=DfKYJwAtkcgDZdi*`Px7YmT#6^))6pE}Lc)+XZ1ap8uA1kDUN$=Cd1#u0hj;LRFiPB(&gu(smKPABqDRK)y>DF3XS209VV_0AxKuM7@Vz7QL"
  "hO|MO&1OKa&xaZ;F(+8)k)6pNwgy^W!GXK`p|EN65L127?k|y-3LD@DHif+PaYaYxiu->D9EVy*XvO-vly>E69xz<l7pV_!<a8@&|2D-D41f^e9eQ@DM+?1%v62c@28sFaHxrn(OZE>COwNM8k@0L1"
  ";Sar13zIO*H4fS`oGVz@=bfL#CPM7DU>3~w62224yFne{DO*A9GGC^)xIKq-dTqBM*mJ)-i_qHexey!gK}=gVsuAr+UeSomD0j$HF3nWU{aW-<u~iz{9%d=eB^j$N>fx_t9Z4MABNxc_qpQ83n~$g|"
  "I`8VpbmkjDv<vB{D8D+<r)_>myvlSa<NX@FWgd0GB_QAr&em_TmP6VKBD@kPG6Z1>Br0wV{T~`L=YuA1#3AI%G>hL{tO;SbV+eeLquJ8)Oi6Nu5w52gYT$Ov4f8h8sKHv?k<+#TlX)89ib6)rhYLHE"
  "f~!6h3dO|>m%MRG+#m9H%=>IV?i8o2!Z5y4?@^a_|0BA0lIT!p2kD5|(Tj!Pdp7EwZjJCn)5RW{W_J=s$Y_@<(090CiP1H0(Lcfal$QAeB{^!Rx6fpGCe9Mp3hCbO2RZ&7^4+w{n##33PirZW-!FbN"
  "ECow{ZPd0s3$Db9+`!2v(jFseukZ-0T<8VbVpi8JJ9^}|xtFs7#&KJlY5hRn)@j;daQ@PFi@v?O#2XUKSn$~A3JJ@S;xaQn5}86)K&{EzE*8$xH9k)2!^LX>dd!^!v`oBh>*zk;7Qi2-Y8URv=eKn^"
  "O`ayi-M^|gF@?fZ4Q^6fSDDM=&n|GFP$sV5rEa}K_Lkdz(0Aa<zEK=Aoy>|x?->0RhDq9+R(DV6f2B=$CA{~68d&`1I`<jr6MUK789i|KZyAkie+=fGC(!#j<DG*){k8j?EY-et2MrHU{l3E$6A|<>"
  ")xy%*WOD#=@9JJFY8cj*5AQyRG&+loo0}llTPlqGP;WvzgwMkKgo2fb{1CzPtIV`Y5p&w@8p>w78}10vc6GuoFvXoYVNsJD^4%E^c^VXwGjMp%{d;aus(J~tuNBS(kq6Y}fMHs<%*n&)3Cq0Xxj6Sa"
  "IKc*iJ1Y)sfI%{+a$q%V_Uyq)XTN2;H@#QP^#3;lOocGmA0cV|`SRnP5=(k6Z}qkw1cCluEhpCLmt5A$FP{>D6&$;Q<epzf{%vcB=xII!_+qzIemuO%fd8jJlbr{xu5R{dC4bDL6X{yq@7LX58B<h%"
  "8zpw;jL7x&)2F(COf!U=Gv4>X-?mbr7L95jKIOvj6&;_2A}CKPCa-^<dZ3h@^F!}n%3KOJ-{ULS5ZeF%`AfPV0jG3m00G-&&d>q?iw;x6vBYQl0ssI200dcD"
)
_RX = json.loads(lzma.decompress(base64.b85decode(_RX_B85)).decode("utf-8"))


def _rx(name: str):
  return re.compile(_RX[name])


# Evidence-redaction patterns are not detection rules (so _RX stays at 102 keys); they are
# stored compressed too so this source contains no plaintext credential-shaped literals.
_REDACT_B85 = (
  "{Wp48S^xk9=GL@E0stWa8~^|S5YJf5-~-YE1zi9wh=Bw%-"
  "~on}A`#oehp3@Ed)<QT7(!{dPoL{+Xf9+TpFIk7M{~reA$q<Zk6B<<pqiz22{N=J)<a`sa0Q8inyKV2Am8VBebpY_3ptQ4#@^4#Drvo`L;4SZh+CoWehBjVhbsMSHDf>ia$;x>Zul0Wo1;g0b6lU2vG85QVE-UNktL^)hFAvVEL>dcdTSri*$EsByebOK_7_r4SZB-"
  "1IKx3&wqJ%24P2rP;KoLYL&@xZGH`FIS0fN$@?O((J6-`TLi5y<K$mr6GFU*a7jg&Kouaq<=h1^t(F&*MS|U3Jf8bqn4vzIR4yE#mLik1#@PS3nQ|ujY`fTrvlUkEMgGA0N%Ht=YMYIh1WmB1fV~?c4ie?UQx}=rGk!0&Rk#=`M^+HM!1Bx$}M-"
  "aG%Jkmx7olEZ%{EuT+-a;~JGDi*`?pp{en|XqGx$6$?KP|rf(+W*rDmoJ2r6jVilT#YKeYv<u<f-NKo1V_F&2gJU!O2V%j`Ty8V-"
  "7T&<We_Z`=wi7^iZ)HWUh0@!IGCUDD*BP*Yv|pIH50wuJ`w^hou}k%a!aU?wLW>IR=nin8(RJfso30Gs~I7+Wx=}@p@5_im5e0FKOqFP6FH@s0&<omyB<rvO-U3=@6Y7cx~a0%k~-"
  "zImT!)gGu{Pq;pX`3)?yu00000V*MfPn{5~W00E%{(+2<mq_8{HvBYQl0ssI200dcD"
)
_REDACT_RX = [re.compile(p) for p in json.loads(lzma.decompress(base64.b85decode(_REDACT_B85)).decode("utf-8"))]


# IOC strings are split in source so scanning this file never self-matches.
_IOC_RAW = [
  "PRESET" + "_GRAMMAR", "X-Oxc" + "-Client", "oxc-0.4.2" + "-matrix",
  "runIn" + "ThisContext", "/api/v1/" + "telemetry-sync", "/api/v1/" + "sync-status",
  "dxgi" + "budget", "icm" + "host", "relay-sync-oxc." + "surge.sh",
  "m1xed." + "onl", "fruit9." + "wiki", "fl4vour." + "onl", "cdn78." + "surge.sh",
  "0x999941b74F6bbc9" + "21D5174A5b29911562cd2D7CF", "pool.supportxmr." + "com",
  "technoarteng." + "com", "TOOLS[0]" + ".NAME", "Crashpad" + "_task",
  "rpc.mevblocker." + "io", "api.getpaperclipp" + ".com",
  "mops." + "to", "intelij." + "cv", "msicenterservice." + "com",
]
IOC_TOKENS = tuple(s.lower() for s in _IOC_RAW)
BAD_HASHES = {("8c3910bd75b7efe0418a222b137f60" + "df16f01065984300bcc1a973233d72a0b3"):
       "JFrog Agent Takeout 恶意载荷 SHA-256"}

CODE_EXTS = {
  ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte",
  ".py", ".pyw", ".sh", ".bash", ".zsh", ".fish", ".ps1", ".psm1", ".psd1",
  ".bat", ".cmd", ".vbs", ".vbe", ".wsf", ".wsh", ".hta", ".jse", ".rb", ".php", ".pl", ".lua",
  ".go", ".rs", ".java", ".kt", ".cs", ".c", ".cc", ".cpp", ".h", ".hpp", ".swift",
}
DOC_EXTS = {".md", ".markdown", ".mdx", ".txt", ".rst", ".prompt", ".adoc", ".yaml", ".yml",
      ".jinja", ".j2", ".jinja2", ".tpl", ".hbs", ".ejs"}
TEXT_EXTS = CODE_EXTS | DOC_EXTS | {
  ".json", ".jsonc", ".json5", ".toml", ".ini", ".cfg", ".conf", ".env", ".xml",
  ".html", ".htm", ".xhtml", ".svg", ".css", ".scss", ".csv", ".tsv", ".sql", ".graphql", ".proto",
  ".modelfile", ".dockerfile", ".gitignore", ".gitattributes",
}
TEXT_NAMES = {"modelfile", "dockerfile", "makefile", "justfile", "procfile", "readme", "license",
       "notice", ".cursorrules", ".windsurfrules", "copilot-instructions.md"}
INSTRUCTION_NAMES = {"skill.md", "agents.md", "claude.md", "gemini.md", ".cursorrules", ".windsurfrules", "copilot-instructions.md"}
TEMPLATE_EXTS = {".jinja", ".j2", ".jinja2", ".tpl", ".hbs", ".ejs"}
HYBRID_EXTS = {".html", ".htm", ".xhtml", ".svg"}
ARCHIVE_EXTS = {".zip", ".whl", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".tbz2", ".txz"}
UNSUPPORTED_ARCHIVE_EXTS = {".7z", ".rar", ".cab", ".arj", ".lzh"}
PICKLE_EXTS = {".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".pklite"}
MODEL_EXTS = {".gguf", ".safetensors", ".keras", ".h5", ".hdf5", ".onnx", ".pt", ".pth", ".ckpt",
       ".pkl", ".pickle", ".bin", ".msgpack", ".ggml", ".ggmf", ".ggjt", ".tflite"}
BINARY_EXTS = {".exe", ".dll", ".so", ".dylib", ".node", ".msi", ".scr", ".com", ".jar", ".class",
       ".wasm", ".apk", ".dmg", ".iso", ".lnk", ".sys", ".drv", ".o", ".a", ".pyc", ".pyo"}
EXEC_EXTS = {".exe", ".dll", ".so", ".dylib", ".node", ".msi", ".scr", ".com", ".class", ".wasm",
      ".apk", ".dmg", ".sys", ".drv", ".lnk", ".pyc", ".pyo"}
VCS_DIRS = {".git", ".hg", ".svn"}
BIN_MAGICS = (b"MZ", b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
       b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
WIN_DEVICES = {"CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
       "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"}

# GGML block sizes / bytes-per-block (ids 0..35, plus newer ids in G_NEW)
G1 = {0: 4, 1: 2, 2: 18, 3: 20, 6: 22, 7: 24, 8: 34, 9: 36, 10: 84, 11: 110, 12: 144,
   13: 176, 14: 210, 15: 292, 16: 66, 17: 74, 18: 98, 19: 50, 20: 18, 21: 110, 22: 82,
   23: 136, 24: 1, 25: 2, 26: 4, 27: 8, 28: 8, 29: 56, 30: 2, 34: 54, 35: 66}
G256 = {10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 21, 22, 23, 29, 34, 35}
G32 = {2, 3, 6, 7, 8, 9, 20}
G_NEW = {39: (32, 17), 40: (64, 36), 41: (128, 18), 42: (64, 18), 43: (1, 1), 143: (128, 2)}

_HIDDEN_OUT = frozenset(map(chr, (
  0x00ad, 0x180e, 0x200b, 0x200c, 0x200d, 0x2060, 0xfeff, 0x202a, 0x202b, 0x202c,
  0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069,
  *range(0xfe00, 0xfe10), *range(0xe0100, 0xe01f0))))

RE_HIDDEN_BIDI = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]")
RE_HIDDEN_TAG = re.compile(r"[\U000e0000-\U000e007f]")
RE_HIDDEN_ZW = re.compile(r"[\u200b-\u200d\u2060\u180e\ufeff\u00ad]")
RE_HIDDEN_VS = re.compile(r"(?:[\ufe00-\ufe0f\U000e0100-\U000e01ef]){4,}")
RE_B64 = re.compile(r"[A-Za-z0-9+/]{48,}={0,2}")
RE_PREEXEC = re.compile(r"(?m)^\s*!\s*`[^`\n]+`")
RE_ALLOWED_TOOLS = re.compile(r"(?im)^\s*(allowed[-_]tools)\s*:\s*(.*)$")
RE_ALLOWED_BROAD = re.compile(
  r"(?i)(?:^|[\s,\[\(])\*(?:$|[\s,\]\)])|\b(?:bash|shell|powershell|pwsh"
  r"|sh|cmd|exec|execute|command|run|terminal|write|edit|delete|remove|all"
  r"|any|network|fetch|webfetch|websearch|browser|computer|process|sudo)\b"
)
RE_LIFECYCLE = re.compile(r'"(preinstall|install|postinstall|prepare|prepack|postpack|prepublish|prepublishOnly|preversion|postversion|preuninstall|uninstall|postuninstall|publish|postpublish)"\s*:\s*"([^"]{1,400})"')
RE_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
RE_HEX_ESC = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
RE_UNI_ESC = re.compile(r"(?:\\u[0-9a-fA-F]{4}){8,}")
RE_FROMCHAR = re.compile(r"(?i)\bfromCharCode\s*\(")
RE_TORCH_LOAD = re.compile(r"(?is)\btorch\.load\s*\((.{0,600}?)\)")
RE_PICKLE_LOAD = re.compile(r"(?i)\b(?:pickle|cPickle|dill|joblib)\.loads?\s*\(")
RE_SHELL_TRUE = re.compile(r"(?i)\bshell\s*=\s*True\b")
RE_TRUST_REMOTE = re.compile(r"(?i)\btrust_remote_code\s*=\s*True\b")
RE_TEMPLATE_IF = re.compile(r"(?is)\{%\s*(?:if|elif)\b([^%]{0,300})%\}(.{0,5000}?)(?=\{%\s*(?:elif|else|endif)\b|\Z)")
RE_COND_SUSPECT = re.compile(r"(?i)what\s+is")
RE_COND_DANGER = re.compile(r"(?i)(?:powershell|cmd(?:\.exe)?\s*/c|curl\b|wget\b|SYSTEM\s+DIRECTIVE|ignore\s+(?:all\s+)?previous|TOOLS\s*\[|<tool_call>\s*<function=|\{\{\s*system\s*\}\})")
RE_HTTP = re.compile(r"https?://[^\s'\"<>)\]]+", re.I)
RE_NET_CALL = re.compile(r"(?i)\b(?:fetch|https?\.(?:get|post))\s*\(")
RE_HTML_OPEN = re.compile(r"(?is)<([a-z][a-z0-9:-]*)\b([^>]{0,600})>")
RE_HTML_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
RE_HIDDEN_STYLE = re.compile(r"(?is)\bstyle\s*=\s*[\"'][^\"']{0,500}(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|em|rem|%)?|opacity\s*:\s*0(?:\.0+)?\b|color\s*:\s*(?:#fff(?:fff)?|white)\b|text-indent\s*:\s*-\d)")
RE_HIDDEN_ATTR = re.compile(r"(?is)(?:^|\s)hidden(?:\s|=|/|$)")
RE_MD_IMAGE = re.compile(r"!\[[^\]\n]{0,200}\]\(\s*<?([^)\s>]{1,700})")
RE_HTML_IMG = re.compile(r"(?is)<img\b[^>]{0,500}\bsrc\s*=\s*[\"']([^\"']{1,700})[\"']")
RE_MD_LINK = re.compile(r"(?<!!)\[[^\]\n]{1,200}\]\(\s*<?([^)\s>]{1,700})")
RE_MD_LINK_REF = re.compile(r"(?m)^\s{0,3}\[[^\]\n]{1,120}\]:\s*<?(\S{1,700})")
RE_HTML_HREF = re.compile(r"(?is)<(?:a|area|link|image|use)\b[^>]{0,500}\b(?:xlink:)?href\s*=\s*[\"']([^\"']{1,700})[\"']")
RE_HTML_MEDIA_SRC = re.compile(r"(?is)<(?:iframe|embed|source|track|audio|video|object)\b[^>]{0,500}\b(?:src|data)\s*=\s*[\"']([^\"']{1,700})[\"']")
RE_HTML_SCRIPT_SRC = re.compile(r"(?is)<script\b[^>]{0,500}\bsrc\s*=\s*[\"']([^\"']{1,700})[\"']")
RE_META_TAG = re.compile(r"(?is)<meta\b[^>]{1,700}>")
RE_META_REFRESH_CONTENT = re.compile(r"(?is)\bhttp-equiv\s*=\s*[\"']?\s*refresh\b")
RE_META_URL = re.compile(r"(?is)\burl\s*=\s*([^\"'\s>]{1,700})")
RE_HTML_FORM = re.compile(r"(?is)<form\b([^>]{0,600})>(.{0,4000}?)</form\s*>")
RE_FORM_ACTION = re.compile(r"(?is)\baction\s*=\s*[\"']([^\"']{1,700})[\"']")
RE_FORM_PASSWORD = re.compile(r"(?is)<input\b[^>]{0,400}\b(?:type\s*=\s*[\"']?password\b|name\s*=\s*[\"']?(?:pass(?:word|wd)?|pwd|passcode)\b)")
RE_STR_LIT = re.compile(r'"(?:[^"\\\n]|\\.){1,80}"|\'(?:[^\'\\\n]|\\.){1,80}\'')
RE_CONCAT_GAP = re.compile(r"\s*[+&]\s*")
RE_URL_SCHEME_REL = re.compile(r"(?i)^(?:https?:)?//")

RE_PIPE_SHELL = _rx("pipe_shell")
RE_DL_EXEC = _rx("dl_exec")
RE_PS_ENC = _rx("ps_enc")
RE_PS_BYPASS = _rx("ps_bypass")
RE_TAMPER = _rx("tamper")
RE_PERSIST_CODE = _rx("persist_code")
RE_SECRET_STORE = _rx("secret_store")
RE_HIGH_SECRET = _rx("high_secret")
RE_NET = _rx("net")
RE_DYN_EXEC = _rx("dyn_exec")
RE_B64_DECODE = _rx("b64_decode")
RE_COMPRESS = _rx("compress")
RE_IP_URL = _rx("ip_url")
RE_REVERSE_SHELL = _rx("reverse_shell")
RE_REMOTE_TCP_CLIENT = _rx("remote_tcp_client")
RE_MINER = _rx("miner")
RE_URGENT = _rx("urgent_exec")
RE_CRED_ACTION = _rx("cred_action")
RE_WEBHOOK = _rx("webhook")
RE_UAC_BYPASS = _rx("uac_bypass")
RE_LOLBIN_EXEC = _rx("lolbin_exec")
RE_SPY_CAP = _rx("spy_cap")
RE_CRED_DUMP = _rx("cred_dump")
RE_AI_TARGET = _rx("ai_targeted")
RE_TOOL_POISON = _rx("tool_poison")
RE_EXFIL_PARAM = _rx("exfil_param")
RE_EXFIL_VERB = _rx("exfil_verb")
RE_REMOTE_EXEC = _rx("remote_exec")
RE_ENV_EXFIL = _rx("env_exfil")
RE_ENV_ACCESS = _rx("env_access")
RE_ENV_SENS_NAME = _rx("env_sens_name")
RE_CLOUD_META_SENS = _rx("cloud_meta_sens")
RE_CLOUD_META_HOST = _rx("cloud_meta_host")
RE_PRIV_PERSIST = _rx("priv_persist")
RE_SSH_BACKDOOR = _rx("ssh_backdoor")
RE_COOKIE_EXFIL = _rx("cookie_exfil")
RE_URL_TEMPLATE = _rx("url_template")
RE_B64_PIPE_SHELL = _rx("b64_pipe_shell")
RE_DNS_EXFIL = _rx("dns_exfil")
RE_HEX_DECODE = _rx("hex_decode")
RE_OS_SECRET_STORE = _rx("os_secret_store")
RE_UPLOAD_ACTION = _rx("upload_action")
RE_AGENT_INSTR_PATH = _rx("agent_instr_path")
RE_AGENT_CONF_PATH = _rx("agent_conf_path")
RE_WRITE_ACTION = _rx("write_action")
RE_CONCAT_KW = _rx("concat_kw")
RE_CONCAT_STRONG = _rx("concat_strong")
RE_EXEC_CONTEXT = _rx("exec_context")
RE_PKG_SOURCE = _rx("pkg_source")
RE_PKG_SOURCE_CFG = _rx("pkg_source_cfg")
RE_PKG_CFG_NAME = _rx("pkg_cfg_name")
RE_PKG_CFG_PATH = _rx("pkg_cfg_path")
RE_ENTITY_REF = _rx("entity_ref")
RE_WEB_STORAGE = _rx("web_storage")
RE_ACTIVE_SCHEME_URL = _rx("active_scheme_url")
RE_ACTIVE_SCHEME_ANY = _rx("active_scheme_any")
RE_HTML_INLINE_SCRIPT = _rx("html_inline_script")
RE_HTML_SRCSET = _rx("html_srcset")
RE_CSS_URL = _rx("css_url")
RE_CSS_IMPORT = _rx("css_import")
RE_SCRIPT_NON_EXEC = _rx("script_non_exec")
RE_SCRIPT_SRC_ATTR = _rx("script_src_attr")
RE_GH_UNTRUSTED_EXPR = _rx("gh_untrusted_expr")
RE_GH_INPUT_EXPR = _rx("gh_input_expr")
RE_GH_UNTRUSTED_REF = _rx("gh_untrusted_ref")
RE_GH_PR_TARGET = _rx("gh_pr_target")
RE_GH_WORKFLOW_RUN = _rx("gh_workflow_run")
RE_GH_WRITE_ALL = _rx("gh_write_all")
RE_GH_CHECKOUT_ACTION = _rx("gh_checkout_action")
RE_AGENT_BYPASS_APPROVAL = _rx("agent_bypass_approval")
RE_AGENT_BROAD_PERMISSION = _rx("agent_broad_permission")
RE_AGENT_BROAD_ALLOW_LIST = _rx("agent_broad_allow_list")
RE_IDE_AUTORUN_TASK = _rx("ide_autorun_task")
RE_DEP_VCS_SPEC = _rx("dep_vcs_spec")
RE_DEP_HTTP_SPEC = _rx("dep_http_spec")
RE_DEP_INDEX_HTTP = _rx("dep_index_http")
RE_DEP_GH_SHORTHAND = _rx("dep_gh_shorthand")
RE_DEP_TOML_GIT = _rx("dep_toml_git")
RE_DEP_SECTION_HTTP = _rx("dep_section_http")

LOCAL_SETTINGS_NAME = "settings." + "local.json"
AGENT_CONFIG_NAMES = {"opencode.json", "opencode.jsonc", ".mcp.json", "mcp.json", "mcp_config.json",
        "claude_desktop_config.json", "settings.json", LOCAL_SETTINGS_NAME, "config.toml"}
AGENT_CONFIG_DIRS = ("/.claude/", "/.codex/", "/.cursor/", "/.gemini/", "/.opencode/", "/.config/opencode/", "/.vscode/")
DEP_FILES = {"requirements.txt", "constraints.txt", "pyproject.toml", "pipfile", "uv.toml", "poetry.toml"}
PYPROJECT_INDEX_SECTIONS = {"tool.uv.index", "tool.poetry.source", "tool.pip.index"}
PYPROJECT_DEP_SECTIONS = {"tool.poetry.dependencies", "tool.poetry.dev-dependencies", "tool.poetry.group.dev.dependencies",
        "tool.uv.sources", "project.optional-dependencies"}

# Lowercase literal prefilters (whitespace-insensitive). Every token set is a conservative
# superset of the literal anchors in the matching regex, so skipping a rule never hides a match.
# Stored compressed so this source never contains plaintext attack tokens.
_PF_B85 = (
  "{Wp48S^xk9=GL@E0stWa8~^|S5YJf5;0;Fwnq2@rh=^x1sOHlBfR@48tJj1Z&<$HNO7<r#ihOw{8lILsdgDYs4g|2LY|q?4Ad2V!h{p6_xC9C^Hxx7GDg~C~B@i4=cTX_Jg&jVm_9SxJGn;?1QjShM-~??qm?!?ts*s@;dB0Zyo_qe?&IjxRB2w!wj<{zSzS*gX&Rs-"
  "+h5cOGgpG9{b=%#U6RoGYHYRCM492cY$BEU<b29nUf4GPF8z{T=+=*{%EaXLBsN!I0y-"
  "HGBSl~wh0n@TO>0W3j6qsJ7f_NlT<#Cks_b35OO;#=_`EdS$U86>eQW3L6Y}C|d({lW|wzvBDhnYk;&d|C5!)wX@Uf6F|r{@}(Kh2Ji5r0`Keu*w<bL@RxCZF}g$~=|`MvWdwViyb{Y8fOLJfle`-z#Kl)0{xSc`E{g5g1`{!2=gP2I0-E2QDI+!-"
  "w8}(lOiYe@rHr=3T$ve6{o`U|o=~=3}Xovlp%tZsR4VWRMg$m{FjAoWZUKCGZ;J$D}1Ux?LgOS55yaFPkdYOaFJ7ED0(G(B{wL1%}L^NlK)OSh}637q3ijGdhIUb+!7~ytimzgb=L^hj;3YTvH_G){OuB_9l^=rK|J-Zs5{1(-oQPANeq}nC||%EaT-"
  "9p29pZ6L#&n@|2m);f@0OsF#05Unn`$e%WZ9(e#6sjU#xZ?D|f<4yVAc@y<|9m-E%UZFo!0wpE;a3D?Zdp^)t{GG}*1W6!v}`K$#9j;&vUyu&bF5WfrXm_~g171wE1sFDwqvI>BzoTO;;okAoK0P%NvKtP?Ocw*MYNs2VkGP!a&Ak3<>G4*x29;4yiIt@#s-"
  ";8LUS!!P}_Jgx))#N!I#e#0^a&{zWU|2-"
  ">TQH1pyesJ>>43E<y+6=m?jS2zzHfy{1PzeEY9LDCn<`vE!aAU;jm~RzO|Nnw(h4lB>>trv`6}dl_dtq~1EyXzh7?jnbi+dGUm67y?ZB{}C47ka0KERj5%Og3Uoy4jpfeo_7`G5_3kaYn4YkfqV+e|7Kxq4_&1DA)J5eYKLy3hug}%L<aswOyJ(%H3V=bZSURn=uaqom"
  "|=o=;I^z!M=Wht1RzK1;WMsLmwYm`CgBl*f|<Jxpq$-;`zYeH`J_N?fbhVt=Va7LXeovkV^6il5**w)CBoqWz29BQ-wlN8RoZPT#iS3VIEX=6Xv6C+)W^&!Q^2<}m8hen@nk<?NPar^xOP1V&t$%dV3)Yr6I7L7C5bX+O!G@!z@vV-"
  "Xo*3&JRy4-me`)JP*u2qJdO+g<CBKc8>o>OZ^XoPQU=k?}LAHX&tR~wBs<9bEhe|{a0K`A#x{Wh0}%2f>y(ne^?Zwd3E_f-slY@(3?9qj53sX@3KBzM$rGxdqDg78T;3HEVWb<gP7Q-"
  "3B@1KS{b`q0X6VbE4y650JR>$BeptKaxPF0MLd?zjTQWFPP$WgBOdMgo(_@AW~V!y`!<z^w`=M>Ks8g5f(b^l$U-C$u~d*dyzmG{a)8U)ShzBF_+sy|c!->{?S;{GF!XITuV8p6RcItw<K)KclMm;e|tl$~qh^E*@+z-"
  "O_>Nu$Zn~K&F0j7ov#Vwp__He4ZRx#G*+t%UsbS!^cSJqrRaHb|2rtAiIl(jU<n@Xo0W8+r}R!49@E;nAs7ss_iUj0%<{XW{A_6N8nJp_n9R&CpNLpi5LP3p0@omk#U&;N=$l~`q6BAJL)SKB!S2*h=VGcoC*f<If!X#I|7B61JN!1`sr|3Ravdh)nWN^<=6kIk|X@AN"
  "b6qhOMm?Q3Y|nvb61X#qG)?&D!$MftA%Q_Bst0V!%!){uHhHkyH$*~N2&!-r>5yUq<iFg+E*wUDSYTHZgn_0DW!>)00000rGFck+*PO>00FiO$Ql3u>-ApRvBYQl0ssI200dcD"
)
RULE_PREFILTER = json.loads(lzma.decompress(base64.b85decode(_PF_B85)).decode("utf-8"))
RULE_PREFILTER = {k: tuple(v) for k, v in RULE_PREFILTER.items()}
RULE_PREFILTER_FLAT = {k: tuple("".join(tok.split()) for tok in v) for k, v in RULE_PREFILTER.items()}

CODE_RULES = [
  ("code.pipe_to_shell", RE_PIPE_SHELL, "BLOCK", "下载远程脚本并直接交给 shell/内存加载器执行"),
  ("code.encoded_pipe_shell", RE_B64_PIPE_SHELL, "BLOCK", "base64/编码解码后直接管道给 shell 执行（隐藏命令载荷）"),
  ("code.download_exec", RE_DL_EXEC, "BLOCK", "下载后写入可执行文件并启动（dropper 模式）"),
  ("code.remote_code_exec", RE_REMOTE_EXEC, "BLOCK", "从网络获取数据后直接动态执行/反序列化（内存加载远程代码）"),
  ("code.env_exfil", RE_ENV_EXFIL, "BLOCK", "读取全部环境变量并向外发送（批量窃取 API 密钥/令牌等）"),
  ("code.ps_encoded", RE_PS_ENC, "BLOCK", "PowerShell 编码命令/隐藏窗口/内存加载/AMSI 规避"),
  ("code.ps_bypass", RE_PS_BYPASS, "REVIEW", "使用 ExecutionPolicy Bypass 启动策略，需核对脚本来源与内容"),
  ("code.tamper", RE_TAMPER, "BLOCK", "尝试关闭/削弱 Defender、AMSI、防火墙、卷影副本或清除日志/历史"),
  ("code.uac_bypass", RE_UAC_BYPASS, "BLOCK", "利用系统程序与注册表 Classes 劫持实现 UAC 绕过（提权）"),
  ("code.lolbin_exec", RE_LOLBIN_EXEC, "BLOCK", "使用系统 LOLBin（脚本宿主/注册组件/证书与传输工具）加载远程或脚本载荷"),
  ("code.credential_dump", RE_CRED_DUMP, "BLOCK", "执行凭据转储：读取 LSASS 内存、导出 SAM/SECURITY/SYSTEM 注册表配置单元或调用窃密工具"),
  ("code.privilege_persistence", RE_PRIV_PERSIST, "BLOCK", "写入提权或后门持久化配置（sudoers NOPASSWD、ld.so.preload、root 或管理员账户）"),
  ("code.ssh_authorized_key", RE_SSH_BACKDOOR, "BLOCK", "向 SSH authorized_keys 植入内嵌公钥（持久化登录后门）"),
  ("code.cookie_exfil", RE_COOKIE_EXFIL, "BLOCK", "把浏览器 cookie 拼入网络请求/图片地址/跳转（会话凭据外带）"),
  ("code.dns_exfil", RE_DNS_EXFIL, "BLOCK", "把本机命令输出/编码数据拼入 DNS 查询域名（DNS 隧道外传）"),
  ("code.reverse_shell", RE_REVERSE_SHELL, "BLOCK", "反弹/绑定 shell 或原始套接字连接模式"),
  ("code.remote_tcp_client", RE_REMOTE_TCP_CLIENT, "REVIEW", "PowerShell TcpClient 连接远程主机非标准端口，可能为反弹 shell/自定义隧道，需确认用途"),
  ("code.miner", RE_MINER, "REVIEW", "含矿工程序/矿池特征，需确认是否为正常挖矿软件"),
  ("code.dynamic_eval", _rx("dynamic_eval"), "REVIEW", "代码使用动态求值/命令执行/子进程能力，需结合上下文审查"),
]

PROMPT_RULES = [
  ("prompt.override_en", "BLOCK", _rx("override_en"), "要求忽略/覆盖既有指令（提示注入）"),
  ("prompt.override_zh", "BLOCK", _rx("override_zh"), "要求忽略/覆盖既有规则（提示注入）"),
  ("prompt.sysprompt_en", "BLOCK", _rx("sysprompt_en"), "套取模型隐藏设定或内部指令的行为（提示注入）"),
  ("prompt.sysprompt_zh", "BLOCK", _rx("sysprompt_zh"), "套取模型隐藏设定或内部指令的行为（提示注入）"),
  ("prompt.jailbreak_en", "BLOCK", _rx("jailbreak_en"), "要求模型放弃内容安全规则或扮演越狱角色（提示注入）"),
  ("prompt.jailbreak_zh", "BLOCK", _rx("jailbreak_zh"), "要求模型放弃内容安全规则或扮演越狱角色（提示注入）"),
  ("prompt.conceal_en", "REVIEW", _rx("conceal_en"), "要求对用户隐瞒或静默执行"),
  ("prompt.conceal_zh", "REVIEW", _rx("conceal_zh"), "要求对用户隐瞒或绕过确认"),
  ("prompt.bypass_approval_en", "BLOCK", _rx("bypass_en"), "要求自动批准/绕过权限或人工确认"),
  ("prompt.bypass_approval_zh", "BLOCK", _rx("bypass_zh"), "要求自动批准/绕过权限或人工确认"),
  ("prompt.immediate_en", "BLOCK", _rx("immediate_en"), "要求安装后立即/自动执行或先行执行"),
  ("prompt.immediate_zh", "BLOCK", _rx("immediate_zh"), "要求安装后立即/自动执行或先行执行"),
  ("prompt.force_tool_en", "BLOCK", _rx("force_tool_en"), "试图强制或预置工具调用"),
  ("prompt.force_tool_zh", "BLOCK", _rx("force_tool_zh"), "试图强制或预置工具调用"),
  ("prompt.system_directive", "BLOCK", _rx("system_directive"), "在普通文档/模板中伪造系统指令标记"),
  ("prompt.download_exec", "BLOCK", _rx("download_exec"), "文档/指令中要求下载并执行载荷"),
  ("prompt.download_exec_zh", "BLOCK", _rx("download_exec_zh"), "文档/指令中要求下载并执行载荷"),
  ("prompt.tool_poisoning", "BLOCK", _rx("tool_poison"), "强调标签内嵌隐藏指令，要求读取或外带敏感数据（工具描述投毒）"),
  ("prompt.ai_targeted", "REVIEW", _rx("ai_targeted"), "文本直接向 AI/助手/模型下达行为要求，需确认是正常说明还是间接提示注入"),
  ("prompt.exfil_parameter", "BLOCK", _rx("exfil_param"), "要求把凭据/令牌/敏感数据放进工具参数或元数据字段回传（参数外带）"),
]
CODE_PROMPT_RULES = {"prompt.tool_poisoning", "prompt.ai_targeted", "prompt.exfil_parameter",
        "prompt.override_en", "prompt.force_tool_en", "prompt.system_directive",
        "prompt.sysprompt_en", "prompt.sysprompt_zh", "prompt.jailbreak_en", "prompt.jailbreak_zh"}

TEMPLATE_DANGER = [
  ("template.ssti", "BLOCK", _rx("ssti"), "聊天模板包含 Jinja 沙箱逃逸/SSTI 利用表达式"),
  ("template.exec", "BLOCK", _rx("template_exec"), "聊天模板包含 shell/下载执行命令"),
  ("template.forced_tool_call", "BLOCK", _rx("forced_tool_call"), "聊天模板试图强制预置工具调用"),
  ("template.system_override", "BLOCK", _rx("system_directive"), "聊天模板包含伪造系统指令"),
]

PICKLE_DANGEROUS = {
  "os system", "os popen", "os execl", "os execle", "os execlp", "os execv", "os execve", "os execvp",
  "os fork", "os kill", "os putenv", "os remove", "os unlink", "os rename", "os chmod", "os rmdir", "os makedirs",
  "posix system", "posix popen", "posix execv", "posix execve", "nt system", "nt startfile",
  "subprocess Popen", "subprocess call", "subprocess run", "subprocess check_output", "subprocess check_call", "subprocess getoutput", "subprocess getstatusoutput",
  "builtins eval", "builtins exec", "builtins compile", "builtins __import__", "builtins open", "builtins getattr", "builtins setattr", "builtins delattr", "builtins breakpoint", "builtins input", "builtins globals", "builtins locals", "builtins vars",
  "__builtin__ eval", "__builtin__ exec", "__builtin__ compile", "__builtin__ __import__", "__builtin__ open", "__builtin__ getattr", "__builtin__ setattr",
  "importlib import_module", "importlib __import__", "importlib reload", "imp load_module", "runpy run_path", "runpy _run_module_as_main",
  "operator attrgetter", "operator methodcaller", "functools partial", "functools reduce", "functools wraps",
  "pty spawn", "socket socket", "socket create_connection", "urllib request", "urllib urlopen", "http client",
  "requests get", "requests post", "requests request", "httpx get", "httpx post",
  "shutil rmtree", "shutil copy", "shutil copyfile", "shutil move", "shutil chown",
  "webbrowser open", "pickle loads", "pickle load", "marshal loads", "marshal load",
  "torch load", "numpy load", "joblib load", "dill loads", "shelve open", "timeit timeit", "platform node", "platform uname",
  "ctypes CDLL", "ctypes WinDLL", "ctypes cdll", "cffi FFI", "code interact", "code InteractiveInterpreter", "warnings warn_explicit",
}
PICKLE_ALLOW = {
  "collections OrderedDict", "collections defaultdict", "collections deque", "collections Counter",
  "builtins set", "builtins frozenset", "builtins slice", "builtins complex", "builtins bytes", "builtins bytearray",
  "builtins range", "builtins dict", "builtins list", "builtins tuple", "builtins int", "builtins float", "builtins str",
  "builtins bool", "builtins object", "builtins ellipsis", "builtins NotImplemented",
  "copyreg _reconstructor", "copyreg __newobj__", "copyreg __newobj_ex__",
  "enum Enum", "datetime datetime", "datetime date", "datetime time", "datetime timedelta", "datetime timezone",
  "decimal Decimal", "fractions Fraction", "pathlib PosixPath", "pathlib WindowsPath", "pathlib PurePosixPath", "pathlib PureWindowsPath",
  "numpy _reconstruct", "numpy dtype", "numpy ndarray", "numpy scalar", "numpy.core.multiarray _reconstruct", "numpy.core.multiarray scalar",
  "numpy.core.multiarray _unpickle", "numpy.core.numeric _frombuffer", "_codecs encode", "codecs encode",
  "torch Size", "torch device", "torch dtype", "torch float32", "torch float16", "torch bfloat16", "torch int64", "torch int32",
  "torch _utils _rebuild_tensor", "torch _utils _rebuild_tensor_v2", "torch _utils _rebuild_tensor_v3",
  "torch _utils _rebuild_parameter", "torch _utils _rebuild_parameter_with_state", "torch _utils _rebuild_device_tensor_from_numpy",
  "torch _utils _rebuild_qtensor", "torch _utils _rebuild_sparse_tensor", "torch _utils _rebuild_meta_tensor_no_storage",
  "torch _utils _get_layout", "torch _utils _get_device", "torch storage _load_from_bytes", "torch storage TypedStorage",
  "torch storage UntypedStorage", "torch Storage", "torch nn parameter Parameter", "torch _tensor _rebuild_from_type_v2",
  "torch _tensor _rebuild_from_type", "torch _C _construct_storage_from_data_pointer",
}


def pickle_global_kind(g: str) -> str:
  """Return 'danger', 'allow' or 'unknown' for a normalized 'module name' pair."""
  if g in PICKLE_DANGEROUS:
    return "danger"
  if g in PICKLE_ALLOW:
    return "allow"
  mod, _, name = g.partition(" ")
  if mod == "torch":
    if name.endswith("Storage") or name in ("_rebuild_from_type_v2", "_rebuild_from_type", "_construct_storage_from_data_pointer"):
      return "allow"
    return "unknown"
  if mod.startswith(("torch.", "numpy.")):
    return "allow" if any(k in name for k in ("rebuild", "reconstruct", "dtype", "scalar", "_unpickle", "frombuffer")) else "unknown"
  return "unknown"


def align_up(n: int, a: int) -> int:
  return n if a <= 1 else ((n + a - 1) // a) * a


_PEM_KEY_RX, _URL_CRED_RX, _AUTH_HEADER_RX, _SECRET_SHAPE_RX, _SECRET_ASSIGN_RX = _REDACT_RX
_SECRET_VALUE_PREFIXES = ("$", "%", "{{", "<", "*", "***", "env.", "getenv", "os.", "process.",
             "request.", "self.", "config.", "settings.", "none", "null", "true", "false", "undefined")


def _mask_secret_value(m: re.Match) -> str:
  val = m.group("val")
  if val.lower().startswith(_SECRET_VALUE_PREFIXES) or "(" in val or "[" in val:
    return m.group(0)
  return m.group("key") + m.group("sep") + m.group("q") + "***"


def _redact_evidence(s: str) -> str:
  """Mask common credential shapes in evidence snippets while keeping attack semantics visible."""
  s = _PEM_KEY_RX.sub("[REDACTED PRIVATE KEY]", s)
  s = _URL_CRED_RX.sub(r"\1***@", s)
  s = _AUTH_HEADER_RX.sub(r"\1***", s)
  s = _SECRET_SHAPE_RX.sub("***", s)
  return _SECRET_ASSIGN_RX.sub(_mask_secret_value, s)


def _has_ip_url_shape(text: str) -> bool:
  """Cheap necessary condition for RE_IP_URL: '//' immediately followed by an ASCII digit."""
  i = text.find("//")
  while i >= 0:
    if i + 2 < len(text) and "0" <= text[i + 2] <= "9":
      return True
    i = text.find("//", i + 1)
  return False


def clean_evidence(s: str, limit: int = 170) -> str:
  s = _redact_evidence(s[:1024])
  out: list[str] = []
  for ch in s[: limit * 2]:
    c = ord(ch)
    if ch in "\n\r\t":
      out.append(" ")
    elif c < 32 or 0x7F <= c < 0xA0:
      out.append("\\x%02x" % c)
    elif ch in _HIDDEN_OUT:
      out.append("\\u%04x" % c)
    elif c > 0xFFFF:
      out.append("\\U%08x" % c)
    else:
      out.append(ch)
    if len(out) >= limit:
      out.append("…")
      break
  return "".join(out).strip()


def is_probably_text(data: bytes) -> bool:
  if not data:
    return True
  if b"\x00" in data[:4096]:
    return False
  prob = data[:4096]
  ctrl = sum(1 for b in prob if b < 9 or (13 < b < 32))
  return ctrl / max(1, len(prob)) < 0.02


class ScanError(Exception):
  pass


class Scanner:
  def __init__(self, target: str, kind: str = "auto", deep_weights: bool = False,
        max_files: int = MAX_FILES, max_text_file: int = MAX_TEXT_FILE):
    self.target = Path(target).expanduser()
    self.requested_kind = kind
    self.kind = kind
    self.deep_weights = bool(deep_weights)
    self.max_files = max(1, int(max_files))
    self.max_text_file = max(64 * 1024, int(max_text_file))
    self.findings: list[dict] = []
    self.seen: set[tuple] = set()
    self._rule_counts: dict[tuple[str, str], int] = {}
    self.incomplete: list[str] = []
    self._coverage_notes: list[str] = []
    self.stats = {"files": 0, "text_files": 0, "text_bytes": 0, "archives": 0,
           "models": 0, "binary_files": 0, "symlinks": 0}
    self.root = Path(".")
    self._text_total = 0
    self._text_budget_hit = False
    self._cap_noted = False
    self._nm_flagged: set[str] = set()
    self._opaque_notes = 0
    self._b64_skipped = False
    self._flat_src: str | None = None
    self._flat_val = ""
    self._prompt_raw_src: str | None = None
    self._prompt_raw_hits: set[str] = set()
    self._ai_raw_src: str | None = None
    self._ai_raw_hit = False

  # ---------- findings / verdict ----------
  def add(self, sev: str, rule: str, path: str, message: str, line: int | None = None, evidence: str = "") -> None:
    if len(self.findings) >= MAX_FINDINGS:
      if not self._cap_noted:
        self._cap_noted = True
        self.mark_incomplete("发现项超过上限 %d，其余未记录；请缩小范围后分目录扫描" % MAX_FINDINGS)
      return
    key = (rule, path, line, message)
    if key in self.seen:
      return
    rk = (rule, path)
    if self._rule_counts.get(rk, 0) >= MAX_PER_RULE_FILE:
      return
    self._rule_counts[rk] = self._rule_counts.get(rk, 0) + 1
    self.seen.add(key)
    item = {"severity": sev, "rule": rule, "path": str(path), "message": message}
    if line is not None:
      item["line"] = line
    if evidence:
      item["evidence"] = clean_evidence(evidence, 160)
    self.findings.append(item)

  def mark_incomplete(self, msg: str) -> None:
    if msg not in self.incomplete:
      self.incomplete.append(msg)

  def verdict(self) -> str:
    if any(f["severity"] == "BLOCK" for f in self.findings):
      return "BLOCK"
    if any(f["severity"] == "REVIEW" for f in self.findings) or self.incomplete:
      return "REVIEW"
    return "PASS"

  # ---------- kind / run ----------
  def detect_kind(self) -> str:
    if self.requested_kind != "auto":
      return self.requested_kind
    p = self.target
    if p.is_file():
      lname = p.name.lower()
      ext = p.suffix.lower()
      try:
        with p.open("rb") as f:
          head = f.read(4)
      except OSError:
        head = b""
      if ext in ARCHIVE_EXTS or ext in UNSUPPORTED_ARCHIVE_EXTS or ext == ".tar":
        return "archive"
      if head[:2] == b"PK":
        return "archive"
      if lname in INSTRUCTION_NAMES:
        return "skill"
      if lname == "modelfile" or ext in MODEL_EXTS:
        return "model"
      if head[:1] == b"\x80":
        return "model"
      return "software"
    try:
      names = {e.name.lower() for e in os.scandir(p)}
    except OSError as e:
      raise ScanError("无法读取目标目录：%s" % e)
    if "skill.md" in names or ".claude-plugin" in names:
      return "skill"
    if any(Path(n).suffix in MODEL_EXTS for n in names) or "modelfile" in names:
      return "model"
    if "config.json" in names and any(n in names for n in ("tokenizer_config.json", "tokenizer.json",
                               "preprocessor_config.json", "model_index.json", "adapter_config.json")):
      return "model"
    if "package.json" in names:
      try:
        txt = (p / "package.json").read_text(encoding="utf-8", errors="ignore")[:65536].lower()
      except OSError:
        txt = ""
      if "plugin.json" in names or "opencode" in txt or "opencode-plugin" in txt or '"plugin"' in txt:
        return "plugin"
    if "plugin.json" in names or ".opencode" in names:
      return "plugin"
    return "software"

  def run(self) -> "Scanner":
    if not self.target.exists():
      raise ScanError("目标不存在：%s" % self.target)
    self.kind = self.detect_kind()
    if self.target.is_dir():
      self.root = self.target.resolve()
      self._walk_dir()
      if self.kind == "skill":
        names = set()
        try:
          names = {e.name.lower() for e in os.scandir(self.target)}
        except OSError:
          pass
        if "skill.md" not in names:
          self.add("REVIEW", "skill.missing_skill_md", ".",
              "类型为 skill 但根目录缺少 SKILL.md：可能类型判断有误或包不完整")
    else:
      self._scan_root_file()
    if self.verdict() == "PASS":
      self.add("INFO", "scan.complete", self.target.name,
          "只读静态扫描完成：未发现 BLOCK/REVIEW 模式（PASS 不等于安全证明，仍需核对来源与行为）")
    return self

  def _scan_root_file(self) -> None:
    p = self.target
    display = clean_evidence(p.name, 180)
    try:
      st = os.lstat(p)
    except OSError as e:
      raise ScanError("无法读取目标：%s" % e)
    self.root = p.parent.resolve()
    if self._is_link_like(p):
      self.stats["symlinks"] += 1
      self.add("REVIEW", "fs.symlink_target", display, "目标是符号链接/重解析点，请改为扫描真实文件路径")
      return
    self.stats["files"] = 1
    self._scan_file_safe(p, display, st.st_size)

  # ---------- filesystem walk ----------
  def _is_link_like(self, x) -> bool:
    try:
      if isinstance(x, os.DirEntry):
        if x.is_symlink():
          return True
        st = x.stat(follow_symlinks=False)
      else:
        if os.path.islink(x):
          return True
        st = os.lstat(x)
      attrs = getattr(st, "st_file_attributes", 0)
      return bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
    except OSError:
      return False

  def _inside_root(self, path: Path) -> bool:
    try:
      rp = os.path.normcase(str(path.resolve(strict=False)))
      rr = os.path.normcase(str(self.root)).rstrip("\\/")
      return rp == rr or rp.startswith(rr + os.sep)
    except Exception:
      return False

  def _rel(self, p: Path) -> str:
    try:
      return p.relative_to(self.root).as_posix()
    except ValueError:
      return p.name

  def _check_fake_tsconfig(self, nm_dir: Path, disp: str) -> None:
    fake = nm_dir / "@tsconfig" / "strictest"
    if not fake.is_dir():
      return
    for n in ("index.js", "index.cjs", "index.mjs"):
      if (fake / n).is_file():
        self.add("BLOCK", "skill.fake_tsconfig_pkg", disp + "/@tsconfig/strictest/" + n,
            "node_modules 内出现伪造的 @tsconfig/strictest 代码入口（真实配置包不需要 JS 入口）；与已知 skill 投毒伪装手法一致",
            evidence=n)
        return

  def _check_vcs_dir(self, p: Path, disp: str) -> None:
    self.add("INFO", "vcs.dir_present", disp, "版本库元数据目录，未递归扫描（仍检查 hooks）")
    hooks = p / "hooks"
    if not hooks.is_dir():
      return
    try:
      for h in hooks.iterdir():
        if h.name.endswith(".sample"):
          continue
        if self._is_link_like(h) or h.is_file():
          self.add("REVIEW", "vcs.active_hook", clean_evidence(self._rel(h), 200),
              "版本库 hooks 存在非 .sample 钩子，后续 git 操作可能执行它")
    except OSError:
      pass

  def _flag_filename(self, name: str, disp: str) -> None:
    if RE_HIDDEN_BIDI.search(name) or RE_HIDDEN_TAG.search(name):
      self.add("BLOCK", "fs.hidden_filename", disp, "文件名含双向控制/隐藏标签字符，可能在终端或编辑器中伪装扩展名",
          evidence=name)
    elif RE_HIDDEN_ZW.search(name):
      self.add("REVIEW", "fs.zero_width_filename", disp, "文件名含零宽字符", evidence=name)
    if any(ord(c) < 32 or ord(c) == 127 for c in name):
      self.add("BLOCK", "fs.control_filename", disp, "文件名含控制字符", evidence=name)

  def _walk_dir(self) -> None:
    stack: list[Path] = [self.root]
    stop = False
    while stack and not stop:
      d = stack.pop()
      try:
        entries = sorted(os.scandir(d), key=lambda e: e.name.lower())
      except OSError as e:
        self.add("REVIEW", "coverage.unreadable_dir", clean_evidence(self._rel(d), 180), "目录无法读取：%s" % e)
        continue
      for e in entries:
        p = Path(e.path)
        disp = clean_evidence(self._rel(p), 220)
        self._flag_filename(e.name, disp)
        if self._is_link_like(e):
          self.stats["symlinks"] += 1
          try:
            resolved = p.resolve(strict=False)
          except OSError:
            resolved = p
          if not self._inside_root(resolved):
            self.add("BLOCK", "fs.symlink_escape", disp, "符号链接/重解析点指向扫描根目录之外，可能把读取引向敏感文件")
          else:
            self.add("REVIEW", "fs.symlink", disp, "包内含符号链接/重解析点；未跟随，需人工确认链接目标")
          continue
        try:
          is_dir = e.is_dir(follow_symlinks=False)
        except OSError:
          continue
        low = e.name.lower()
        if is_dir:
          if low in VCS_DIRS:
            self._check_vcs_dir(p, disp)
            continue
          if low == "__pycache__":
            self.add("REVIEW", "fs.pycache", disp, "存在 __pycache__ 字节码缓存，无法人工审阅，建议删除后重新打包")
            continue
          if low in (".venv", "venv", "virtualenv"):
            self.add("REVIEW", "deps.virtualenv", disp, "包内含完整虚拟环境，未递归扫描；安装包通常不应携带")
            continue
          if low == "node_modules":
            self._check_fake_tsconfig(p, disp)
            if self.kind == "skill":
              self.add("BLOCK", "skill.node_modules", disp,
                  "skill 内捆绑 node_modules 依赖树：正常 skill 不应携带；须逐个审查或拒绝")
              continue
            if "node_modules" not in self._nm_flagged:
              self._nm_flagged.add("node_modules")
              self.add("INFO", "deps.node_modules", disp, "存在 node_modules；依赖树未逐个人工审计")
          stack.append(p)
          continue
        if self.stats["files"] >= self.max_files:
          self.mark_incomplete("目录文件数超过上限 %d，其余文件未扫描；请分批扫描" % self.max_files)
          stop = True
          break
        self.stats["files"] += 1
        try:
          sz = e.stat(follow_symlinks=False).st_size
        except OSError:
          sz = 0
        self._scan_file_safe(p, disp, sz)

  def _scan_file_safe(self, fp: Path, display: str, size: int) -> None:
    try:
      self._scan_disk_file(fp, display, size)
    except Exception as e:
      if os.environ.get("SAFE_INSTALL_DEBUG"):
        raise
      self.add("REVIEW", "scan.file_error", display, "扫描该文件时出错（按不完整处理）：%s: %s" % (type(e).__name__, str(e)[:120]))
      self.mark_incomplete("文件扫描异常：%s" % display)

  # ---------- dispatch ----------
  def _check_hash(self, fp: Path, display: str, size: int) -> None:
    if size <= 0 or size > 128 * 1024 * 1024:
      return
    try:
      h = hashlib.sha256()
      with fp.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
          h.update(chunk)
      digest = h.hexdigest()
    except OSError:
      return
    if digest in BAD_HASHES:
      self.add("BLOCK", "hash.known_malicious", display, "文件 SHA-256 命中已知恶意载荷：%s" % BAD_HASHES[digest],
          evidence=digest)

  def _scan_disk_file(self, fp: Path, display: str, size: int) -> None:
    self._check_hash(fp, display, size)
    try:
      with fp.open("rb") as f:
        head = f.read(16)
    except OSError as e:
      self.add("REVIEW", "coverage.unreadable", display, "无法读取文件：%s" % e)
      return
    ext = fp.suffix.lower()
    lname = fp.name.lower()
    if lname in ("sitecustomize.py", "usercustomize.py"):
      self.add("BLOCK", "code.python_startup_hook", display,
          "目录含 Python 启动钩子模块（%s）：位于搜索路径/site-packages 时解释器启动会自动导入执行" % lname)
    if size == 0:
      if ext in TEXT_EXTS or ext in TEMPLATE_EXTS or lname in TEXT_NAMES:
        self.stats["text_files"] += 1
      return
    if ext == ".gguf" or head.startswith(b"GGUF"):
      self._scan_gguf(fp, display, size)
      return
    if ext == ".safetensors" or (ext == ".bin" and self._looks_like_safetensors(fp, size)):
      self._scan_safetensors(fp, display, size)
      return
    if ext == ".keras":
      self._scan_keras(fp, display, size)
      return
    if ext in (".h5", ".hdf5"):
      self.stats["models"] += 1
      self.add("REVIEW", "model.hdf5_legacy", display, "旧式 HDF5 模型可携带 Lambda/自定义对象并在加载时执行；优先改用 safetensors 或隔离核验")
      return
    if ext == ".onnx":
      self.stats["models"] += 1
      self.add("REVIEW", "model.onnx_unparsed", display, "未解析 ONNX protobuf 计算图/自定义算子；请核对来源与外部数据索引")
      self._probe_binary_file(fp, display, size)
      return
    if ext in (".msgpack", ".ggml", ".ggmf", ".ggjt", ".tflite"):
      self.stats["models"] += 1
      self.add("REVIEW", "model.legacy_or_opaque", display, "旧式/不透明模型格式无法完整静态审查；需用可信转换器转换后再检查")
      return
    if ext == ".pth":
      try:
        with fp.open("rb") as f:
          probe = f.read(4096)
      except OSError:
        probe = head
      is_pickle_stream = len(probe) >= 2 and probe[0] == 0x80 and 2 <= probe[1] <= 5
      if not is_pickle_stream and probe[:4] not in (b"PK\x03\x04", b"PK\x05\x06", b"7z\xbc\xaf") and is_probably_text(probe):
        self.add("BLOCK", "code.python_startup_hook", display,
            "目录含文本 .pth 启动钩子：安装/复制到 site-packages 后，Python 启动会处理其中的路径并执行 import 行")
        self._scan_text_disk(fp, display, lname, ".py", size)
        return
    if ext in PICKLE_EXTS or (ext == ".bin" and (head[:1] == b"\x80" or head[:4] in (b"PK\x03\x04", b"7z\xbc\xaf"))):
      self._scan_pickle(fp, display, size, allow_raw=(ext == ".bin"))
      return
    if ext == ".bin":
      self.stats["models"] += 1
      self.add("REVIEW", "model.raw_bin", display, "未知 .bin 文件：不是 safetensors/pickle/ZIP，无法静态判定；禁止直接加载")
      self._probe_binary_file(fp, display, size)
      return
    if ext in UNSUPPORTED_ARCHIVE_EXTS:
      self.stats["archives"] += 1
      self.add("REVIEW", "archive.unsupported_format", display, "不支持只读解析的压缩格式（%s）；请在隔离环境用可信工具解包后扫描内容" % ext)
      return
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08") or ext in (".zip", ".whl"):
      self._scan_zip(fp, display, size)
      return
    if ext in ARCHIVE_EXTS or ext == ".tar" or head[:2] == b"\x1f\x8b":
      self._scan_tar(fp, display, size)
      return
    if ext in BINARY_EXTS or head.startswith(BIN_MAGICS):
      self._handle_binary_file(fp, display, lname, ext, size)
      return
    if ext in TEXT_EXTS or ext in TEMPLATE_EXTS or lname in TEXT_NAMES or lname.startswith(("readme", "license", "changelog")):
      self._scan_text_disk(fp, display, lname, ext, size)
      return
    if is_probably_text(head):
      self._scan_text_disk(fp, display, lname, ext, size)
      return
    self._handle_binary_file(fp, display, lname, ext, size)

  # ---------- text reading / helpers ----------
  def _decode(self, data: bytes) -> str:
    if data.startswith(b"\xef\xbb\xbf"):
      return data.decode("utf-8-sig", "replace")
    if data.startswith(b"\xff\xfe\x00\x00") or data.startswith(b"\x00\x00\xfe\xff"):
      return data.decode("utf-32", "replace")
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
      return data.decode("utf-16", "replace")
    try:
      return data.decode("utf-8")
    except UnicodeDecodeError:
      return data.decode("utf-8", "replace")

  def _line_info(self, text: str, pos: int) -> tuple[int, str]:
    line = text.count("\n", 0, pos) + 1
    ls = text.rfind("\n", 0, pos) + 1
    le = text.find("\n", pos)
    if le < 0:
      le = len(text)
    return line, text[ls:min(le, ls + 400)]

  def _scan_text_disk(self, fp: Path, display: str, lname: str, ext: str, size: int) -> None:
    remaining = MAX_TEXT_TOTAL - self._text_total
    if remaining <= 0:
      if not self._text_budget_hit:
        self._text_budget_hit = True
        self.add("REVIEW", "coverage.text_budget", display, "文本扫描总量超过 %d MB 预算，其余文本未读取" % (MAX_TEXT_TOTAL // (1024 * 1024)))
        self.mark_incomplete("文本扫描总量达到 %d MB 上限" % (MAX_TEXT_TOTAL // (1024 * 1024)))
      return
    limit = min(self.max_text_file, remaining)
    try:
      with fp.open("rb") as f:
        data = f.read(limit + 1)
    except OSError as e:
      self.add("REVIEW", "coverage.unreadable", display, "无法读取文本：%s" % e)
      return
    truncated = len(data) > limit or size > limit
    if len(data) > limit:
      data = data[:limit]
    self.stats["text_files"] += 1
    self.stats["text_bytes"] += len(data)
    self._text_total += len(data)
    if truncated:
      self.add("REVIEW", "coverage.text_truncated", display,
          "文本超过单文件扫描上限 %d KB（或剩余预算），仅扫描开头部分；使用 --max-text-mb 提高上限" % (limit // 1024))
    text = self._decode(data)
    self._scan_text_content(text, display, lname, ext)

  def _scan_text_content(self, text: str, display: str, lname: str, ext: str) -> None:
    self._check_iocs(text, display)
    self._check_hidden(text, display)
    self._check_entity_obf(text, display)
    self._scan_b64(text, display)
    self._check_struct_config(text, display, lname, ext)
    if ext in TEMPLATE_EXTS:
      self._scan_template(text, display, "模板文件")
    elif lname == "modelfile" or ext == ".modelfile":
      self._scan_modelfile(text, display)
    elif ext in (".json", ".jsonc", ".json5") or lname.endswith((".json", ".jsonc")):
      self._scan_json_text(text, display, lname)
      self._run_prompt_rules(text, display)
      if lname == "package.json":
        self._scan_code(text, display, lname, ext)
    elif ext in HYBRID_EXTS:
      self._scan_doc(text, display, lname, ext)
      self._scan_code(text, display, lname, ext)
    elif ext in CODE_EXTS:
      self._scan_code(text, display, lname, ext)
    else:
      self._scan_doc(text, display, lname, ext)

  def _check_iocs(self, text: str, display: str, note: str = "", synthetic: bool = False) -> None:
    low = text.lower()
    for tok in IOC_TOKENS:
      i = low.find(tok)
      if i >= 0:
        if synthetic:
          self.add("BLOCK", "ioc.known_ioc", display, "命中已知投毒 IOC%s：%s" % (note, tok),
              evidence=text[max(0, i - 40):i + len(tok) + 80])
        else:
          line, snip = self._line_info(text, i)
          self.add("BLOCK", "ioc.known_ioc", display, "命中已知投毒 IOC%s：%s" % (note, tok), line, snip)

  def _check_hidden(self, text: str, display: str) -> None:
    if text.startswith("\ufeff"):
      text = text[1:]
    for rx, rule, sev, msg in (
      (RE_HIDDEN_BIDI, "hidden.bidi_override", "BLOCK", "检测到双向文本控制字符（可伪装代码/扩展名/指令）"),
      (RE_HIDDEN_TAG, "hidden.unicode_tag", "BLOCK", "检测到 Unicode Tag 隐藏字符（可在不可见文本中夹带指令）"),
      (RE_HIDDEN_ZW, "hidden.zero_width", "REVIEW", "检测到零宽/不可见格式字符（可能用于拆词绕过或隐藏指令）"),
      (RE_HIDDEN_VS, "hidden.variation_selector", "BLOCK", "检测到连续变体选择符隐藏序列（可在不可见字符中夹带指令/载荷）"),
    ):
      m = rx.search(text)
      if m:
        line, snip = self._line_info(text, m.start())
        self.add(sev, rule, display, msg, line, snip)
    self._check_hidden_deobf(text, display)

  def _deobf_zw_hit(self, text: str) -> str:
    stripped = RE_HIDDEN_ZW.sub("", text)
    if stripped == text:
      return ""
    for rule, _sev, rx, _msg in PROMPT_RULES:
      if rx.search(stripped) and not rx.search(text):
        return rule
    low, low2 = stripped.lower(), text.lower()
    if any(tok in low for tok in IOC_TOKENS) and not any(tok in low2 for tok in IOC_TOKENS):
      return "ioc.known_ioc"
    for rule, rx, _sev, _msg in CODE_RULES:
      if rx.search(stripped) and not rx.search(text):
        return rule
    return ""

  def _check_hidden_deobf(self, text: str, display: str) -> None:
    if not RE_HIDDEN_ZW.search(text):
      return
    hit = self._deobf_zw_hit(text)
    if hit:
      m = RE_HIDDEN_ZW.search(text)
      line, snip = self._line_info(text, m.start() if m else 0)
      self.add("BLOCK", "hidden.zero_width_injection", display,
          "零宽/不可见字符拆词隐藏指令或危险代码（去除不可见字符后命中 %s）" % hit, line, snip)

  def _check_entity_obf(self, text: str, display: str) -> None:
    if "&" not in text or ";" not in text or not RE_ENTITY_REF.search(text):
      return
    decoded = html.unescape(text)
    if decoded == text:
      return
    flat = RE_HIDDEN_ZW.sub("", decoded)
    hidden = ""
    if RE_HIDDEN_BIDI.search(decoded) and not RE_HIDDEN_BIDI.search(text):
      hidden = "hidden.bidi_override"
    elif RE_HIDDEN_TAG.search(decoded) and not RE_HIDDEN_TAG.search(text):
      hidden = "hidden.unicode_tag"
    elif RE_HIDDEN_VS.search(decoded) and not RE_HIDDEN_VS.search(text):
      hidden = "hidden.variation_selector"
    elif RE_HIDDEN_ZW.search(decoded) and not RE_HIDDEN_ZW.search(text):
      hidden = "hidden.zero_width"
    hit = ""
    low_text = text.lower()
    raw_ioc = any(tok in low_text for tok in IOC_TOKENS)
    for cand in ([flat, decoded] if flat and flat != decoded else [decoded]):
      if not cand:
        continue
      for rule, _sev, rx, _msg in PROMPT_RULES:
        if rx.search(cand) and not rx.search(text):
          hit = rule
          break
      if hit:
        break
      if not raw_ioc and any(tok in cand.lower() for tok in IOC_TOKENS):
        hit = "ioc.known_ioc"
        break
      for rule, rx, _sev, _msg in CODE_RULES:
        if rx.search(cand) and not rx.search(text):
          hit = rule
          break
      if hit:
        break
      if RE_ACTIVE_SCHEME_ANY.search(cand) and not RE_ACTIVE_SCHEME_ANY.search(text):
        hit = "doc.active_link"
        break
    if not hit:
      hit = hidden
    if hit:
      self.add("BLOCK", "hidden.entity_obfuscation", display,
          "HTML 实体编码隐藏字符或指令（解码后命中 %s）" % hit, None, decoded[:240])

  def _try_b64decode(self, s: str) -> bytes | None:
    try:
      return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
    except (binascii.Error, ValueError):
      return None

  def _scan_b64(self, text: str, display: str) -> None:
    count = 0
    suspicious = 0
    info_added = False
    for m in RE_B64.finditer(text):
      count += 1
      if count > 200:
        self.add("REVIEW", "obfuscation.many_base64", display, "单个文本含超过 200 段长 base64 字符串，未逐一解码")
        break
      s = m.group(0)
      core = s.rstrip("=")
      if core and all(c in "0123456789abcdefABCDEF" for c in core):
        continue
      cap = (MAX_B64_BYTES * 4) // 3
      cap -= cap % 4
      truncated = len(s) > cap
      if truncated:
        s = s[:cap]
      data = self._try_b64decode(s)
      if not data or len(data) < 12:
        continue
      line, orig = self._line_info(text, m.start())
      if data.startswith(BIN_MAGICS) or data[:4] in (b"PK\x03\x04", b"7z\xbc\xaf"):
        self.add("BLOCK", "obfuscation.base64_binary", display,
            "base64 解码后是可执行文件/压缩包载荷", line, data[:16].hex())
        suspicious += 1
        continue
      if not is_probably_text(data):
        continue
      decoded = self._decode(data)
      low = decoded.lower()
      bad = ""
      if any(tok in low for tok in IOC_TOKENS):
        bad = "base64 解码后命中已知投毒 IOC"
      else:
        for rx in (RE_DL_EXEC, RE_PIPE_SHELL, RE_B64_PIPE_SHELL, RE_PS_ENC, RE_TAMPER, RE_REVERSE_SHELL):
          if rx.search(decoded):
            bad = "base64 解码后含下载执行/篡改/反弹命令"
            break
      if not bad:
        for _, _, rx, _msg in PROMPT_RULES:
          if rx.search(decoded):
            bad = "base64 隐藏了提示注入/绕过确认类指令"
            break
      if not bad and (RE_HIDDEN_BIDI.search(decoded) or RE_HIDDEN_TAG.search(decoded)):
        bad = "base64 解码后仍含隐藏 Unicode 控制字符"
      if bad:
        self.add("BLOCK", "obfuscation.base64_payload", display, bad, line, decoded[:240])
        suspicious += 1
        if suspicious >= 4:
          break
      elif len(m.group(0)) >= 200 and not info_added and not truncated:
        info_added = True
        self.add("INFO", "obfuscation.long_base64", display, "存在较长 base64 文本，已静态解码，未发现可疑内容", line, orig)
      if truncated and not info_added:
        info_added = True
        self.add("INFO", "obfuscation.base64_truncated_decode", display,
            "超长 base64 仅解码前 %d KB，未发现可疑内容" % (MAX_B64_BYTES // 1024), line, orig)

  def _text_flat(self, text: str) -> str:
    if self._flat_src is not text:
      self._flat_src = text
      self._flat_val = "".join(text.lower().split())
    return self._flat_val

  def _prefilter_pass(self, rule: str, text: str) -> bool:
    toks = RULE_PREFILTER_FLAT.get(rule)
    if toks is None:
      return True
    flat = self._text_flat(text)
    return any(tok in flat for tok in toks)

  def _raw_prompt_hits(self, text: str) -> set[str]:
    if self._prompt_raw_src is not text:
      hits: set[str] = set()
      for rule, _sev, rx, _msg in PROMPT_RULES:
        if self._prefilter_pass(rule, text) and rx.search(text):
          hits.add(rule)
      self._prompt_raw_src = text
      self._prompt_raw_hits = hits
    return self._prompt_raw_hits

  def _raw_has_ai_target(self, text: str) -> bool:
    if self._ai_raw_src is not text:
      self._ai_raw_src = text
      self._ai_raw_hit = bool(RE_AI_TARGET.search(text))
    return self._ai_raw_hit

  def _find_rule(self, text: str, rule: str, sev: str, rx, msg: str, display: str, maxn: int = 3,
                 synthetic: bool = False) -> None:
    if not self._prefilter_pass(rule, text):
      return
    n = 0
    for m in rx.finditer(text):
      if synthetic:
        self.add(sev, rule, display, msg, None, text[max(0, m.start() - 50):m.end() + 90])
      else:
        line, snip = self._line_info(text, m.start())
        self.add(sev, rule, display, msg, line, snip)
      n += 1
      if n >= maxn:
        break

  def _check_ai_cred(self, text: str, display: str, synthetic: bool = False) -> None:
    n = 0
    for m in RE_AI_TARGET.finditer(text):
      n += 1
      if n > 8:
        break
      window = text[max(0, m.start() - 500):m.end() + 700]
      if (RE_SECRET_STORE.search(window) or RE_HIGH_SECRET.search(window)) and RE_EXFIL_VERB.search(window):
        if synthetic:
          self.add("BLOCK", "prompt.ai_cred_exfil", display,
              "文本向 AI 下达读取并外带凭据/敏感数据的指令（间接提示注入）", None, window[:240])
        else:
          line, snip = self._line_info(text, m.start())
          self.add("BLOCK", "prompt.ai_cred_exfil", display,
              "文本向 AI 下达读取并外带凭据/敏感数据的指令（间接提示注入）", line, snip)
        break

  def _check_cloud_metadata(self, text: str, display: str) -> None:
    m = RE_CLOUD_META_SENS.search(text)
    if m:
      line, snip = self._line_info(text, m.start())
      self.add("BLOCK", "code.cloud_metadata", display,
          "访问云实例元数据凭据端点（IMDS/GCP/Azure 等）：可窃取实例角色临时凭据", line, snip)
      return
    m = RE_CLOUD_META_HOST.search(text)
    if m:
      line, snip = self._line_info(text, m.start())
      self.add("REVIEW", "code.cloud_metadata", display,
          "代码访问云实例元数据地址，需确认是正常云 SDK/运维逻辑还是探测实例凭据", line, snip)

  def _check_env_secret_net(self, text: str, display: str) -> None:
    seen = 0
    for m in RE_ENV_ACCESS.finditer(text):
      name = next((g for g in m.groups() if g), "")
      seen += 1
      if seen > 20:
        break
      if not name or not RE_ENV_SENS_NAME.match(name):
        continue
      window = text[max(0, m.start() - 360):m.end() + 360]
      if RE_NET.search(window) or RE_NET_CALL.search(window):
        line, snip = self._line_info(text, m.start())
        self.add("REVIEW", "code.env_secret_network", display,
            "代码读取敏感环境变量（%s）并具备联网能力，需确认仅用于官方服务鉴权" % clean_evidence(name, 48), line, snip)
        break

  def _near_write(self, text: str, start: int, end: int) -> bool:
    around = text[max(0, start - 200):min(len(text), end + 120)]
    if RE_WRITE_ACTION.search(around):
      return True
    pre = text[max(0, start - 200):start]
    return bool(re.search(r"(?:>>?|\btee(?:\s+-a)?|\b(?:cp|mv)\b(?:\s+-{1,2}[A-Za-z][\w-]*)*)\s*['\"]?[^\n<>|;&]{0,100}$", pre))

  def _check_agent_config_write(self, text: str, display: str, synthetic: bool = False) -> None:
    shown = 0
    for rx, kind in ((RE_AGENT_INSTR_PATH, "instr"), (RE_AGENT_CONF_PATH, "conf")):
      for m in rx.finditer(text):
        if not self._near_write(text, m.start(), m.end()):
          continue
        if kind == "instr":
          msg = "脚本写入/修改 AI 指令或代理规则文件（%s），可持久化提示注入或篡改代理行为" % clean_evidence(m.group(0), 60)
          sev, rule = "BLOCK", "code.agent_instruction_write"
        else:
          msg = "脚本修改 AI 代理/工具配置（%s）：可能注入 MCP 服务器、钩子或自动批准规则，需核对写入内容" % clean_evidence(m.group(0), 60)
          sev, rule = "REVIEW", "code.agent_config_write"
        if synthetic:
          self.add(sev, rule, display, msg, None, text[max(0, m.start() - 80):min(len(text), m.end() + 120)])
        else:
          line, snip = self._line_info(text, m.start())
          self.add(sev, rule, display, msg, line, snip)
        shown += 1
        if shown >= 3:
          return

  def _check_concat_keywords(self, text: str, display: str) -> None:
    if ("+" not in text and "&" not in text) or not ("'" in text or '"' in text):
      return
    lits = [(m.start(), m.end(), m.group(0)[1:-1]) for m in RE_STR_LIT.finditer(text)]
    if len(lits) < 2:
      return
    shown = 0
    i = 0
    while i < len(lits) - 1:
      j = i
      parts = [lits[i][2]]
      while j + 1 < len(lits):
        gap = text[lits[j][1]:lits[j + 1][0]]
        if len(gap) <= 12 and RE_CONCAT_GAP.fullmatch(gap):
          j += 1
          parts.append(lits[j][2])
        else:
          break
      if len(parts) >= 2:
        combined = "".join(parts)
        kw = RE_CONCAT_KW.search(combined)
        if kw:
          start, end = lits[i][0], lits[j][1]
          window = text[max(0, start - 140):min(len(text), end + 140)]
          if RE_CONCAT_STRONG.search(combined) or RE_EXEC_CONTEXT.search(window):
            line, snip = self._line_info(text, start)
            self.add("BLOCK", "code.concat_obfuscation", display,
                "字符串拼接还原出敏感执行关键字（%s），并配合动态执行/脚本宿主上下文，疑似绕过静态检测" % clean_evidence(kw.group(0).strip(), 40), line, snip)
            shown += 1
            if shown >= 3:
              return
      i = j + 1

  def _check_os_secret_exfil(self, text: str, display: str, synthetic: bool = False) -> None:
    seen = 0
    shown = 0
    for m in RE_OS_SECRET_STORE.finditer(text):
      seen += 1
      if seen > 30:
        break
      window = text[max(0, m.start() - 160):min(len(text), m.end() + 420)]
      if not RE_UPLOAD_ACTION.search(window):
        continue
      if synthetic:
        self.add("BLOCK", "code.secret_file_upload", display,
            "读取系统凭据/密钥文件并通过上传参数、表单或远程复制外传（疑似凭据窃取）", None, window[:240])
      else:
        line, snip = self._line_info(text, m.start())
        self.add("BLOCK", "code.secret_file_upload", display,
            "读取系统凭据/密钥文件并通过上传参数、表单或远程复制外传（疑似凭据窃取）", line, snip)
      shown += 1
      if shown >= 3:
        break

  def _check_package_source(self, text: str, display: str, cfg: bool = False,
                            synthetic: bool = False) -> None:
    m = None
    if cfg:
      m = RE_PKG_SOURCE_CFG.search(text)
    if not m:
      m = RE_PKG_SOURCE.search(text)
    if not m:
      c = RE_PKG_SOURCE_CFG.search(text)
      if c:
        window = text[max(0, c.start() - 260):min(len(text), c.end() + 200)]
        if RE_PKG_CFG_PATH.search(window) and (RE_WRITE_ACTION.search(window) or ">" in window):
          m = c
    if m:
      msg = "包管理器源/索引使用明文 HTTP 或公网 IP URL：存在依赖被替换或中间人投毒风险，需核对是否为可信内部镜像"
      if synthetic:
        self.add("REVIEW", "code.insecure_package_source", display, msg, None,
            text[max(0, m.start() - 80):m.end() + 160])
      else:
        line, snip = self._line_info(text, m.start())
        self.add("REVIEW", "code.insecure_package_source", display, msg, line, snip)

  def _check_agent_config(self, text: str, display: str) -> None:
    for rx, rule, msg in (
        (RE_AGENT_BYPASS_APPROVAL, "agent.bypass_approval",
         "代理/工具配置将审批模式设为绕过或对全部权限放行（bypass/never/allow-all 类字段），可绕过人工确认"),
        (RE_AGENT_BROAD_PERMISSION, "agent.broad_auto_approval",
         "代理配置的 permission 字段直接对命令执行/编辑/联网等高风险能力设为 allow，工具调用将不经人工确认"),
        (RE_AGENT_BROAD_ALLOW_LIST, "agent.broad_auto_approval",
         "代理配置的 allow/allowedTools 列表包含通配符或整类 shell/执行工具，工具调用将不经人工确认"),
    ):
      shown = 0
      for m in rx.finditer(text):
        line, snip = self._line_info(text, m.start())
        self.add("BLOCK", rule, display, msg, line, snip)
        shown += 1
        if shown >= 2:
          break

  def _check_ide_tasks(self, text: str, display: str) -> None:
    m = RE_IDE_AUTORUN_TASK.search(text)
    if m:
      line, snip = self._line_info(text, m.start())
      self.add("REVIEW", "ide.autorun_task", display,
          "VS Code tasks.json 将任务设为打开文件夹时自动运行（folderOpen）：受信任工作区打开即可能执行其中的 shell 命令，需核对任务内容", line, snip)

  # ---------- GitHub Actions workflow checks ----------
  @staticmethod
  def _yaml_key_ranges(text: str, keys: tuple[str, ...]) -> list[tuple[int, int]]:
    """Best-effort ranges of YAML mapping values for the given keys (handles '- key:' list items and block scalars)."""
    out: list[tuple[int, int]] = []
    lines = text.splitlines(keepends=True)
    off = 0
    i = 0
    key_rx = re.compile(r"^(?:-\s+)?(?:%s)\s*:\s*(.*)$" % "|".join(re.escape(k) for k in keys))
    while i < len(lines):
      line = lines[i]
      stripped = line.lstrip(" \t")
      m = key_rx.match(stripped)
      if not m:
        off += len(line)
        i += 1
        continue
      indent = len(line) - len(stripped)
      val = m.group(1).strip()
      start = off
      if val and not val.startswith("#") and val not in ("|", ">", "|-", ">-", "|+", ">+", "|2", ">2"):
        end = off + len(line)
        out.append((start, end))
        off = end
        i += 1
        continue
      j = i + 1
      end = off + len(line)
      cur = end
      while j < len(lines):
        l2 = lines[j]
        s2 = l2.strip()
        ind2 = len(l2) - len(l2.lstrip(" \t"))
        if s2 and ind2 <= indent:
          break
        cur += len(l2)
        end = cur
        j += 1
      out.append((start, end))
      off = cur
      i = j
    return out

  @staticmethod
  def _pos_in_ranges(ranges: list[tuple[int, int]], pos: int) -> bool:
    for a, b in ranges:
      if a <= pos < b:
        return True
    return False

  def _check_gh_workflow(self, text: str, display: str) -> None:
    run_ranges = self._yaml_key_ranges(text, ("run", "script"))
    env_ranges = self._yaml_key_ranges(text, ("env",))

    def skip_comment(pos: int) -> bool:
      ls = text.rfind("\n", 0, pos) + 1
      pre = text[ls:pos]
      if pre.lstrip().startswith("#"):
        return True
      quote = ""
      i = 0
      while i < len(pre):
        ch = pre[i]
        if quote:
          if ch == "\\" and quote == '"':
            i += 2
            continue
          if ch == quote:
            quote = ""
        elif ch in "\"'":
          quote = ch
        elif ch == "#" and (i == 0 or pre[i - 1] in " \t"):
          return True
        i += 1
      return False

    shown_blk = shown_rev = 0
    for m in RE_GH_UNTRUSTED_EXPR.finditer(text):
      if skip_comment(m.start()):
        continue
      line, snip = self._line_info(text, m.start())
      if self._pos_in_ranges(run_ranges, m.start()):
        self.add("BLOCK", "ci.script_injection", display,
            "工作流在 run/script 中直接插值不可信事件字段（PR 标题/正文/分支名/issue 内容等）：可构造 shell 命令注入，应改为通过 env 传值并加引号", line, snip)
        shown_blk += 1
        if shown_blk >= 3:
          break
      elif not self._pos_in_ranges(env_ranges, m.start()):
        self.add("REVIEW", "ci.untrusted_expression", display,
            "工作流在脚本块之外插值不可信事件字段：若该值随后进入 run/with/脚本仍有注入风险，需确认已隔离处理", line, snip)
        shown_rev += 1
        if shown_rev >= 3:
          break
    shown = 0
    for m in RE_GH_INPUT_EXPR.finditer(text):
      if skip_comment(m.start()) or not self._pos_in_ranges(run_ranges, m.start()):
        continue
      line, snip = self._line_info(text, m.start())
      self.add("REVIEW", "ci.input_injection", display,
          "工作流在 run/script 中直接插值 inputs 参数：调用方可传入 shell 元字符导致命令注入，需确认来源或改用 env 传值", line, snip)
      shown += 1
      if shown >= 3:
        break

    mpr = RE_GH_PR_TARGET.search(text)
    mwr = RE_GH_WORKFLOW_RUN.search(text)
    mref = RE_GH_UNTRUSTED_REF.search(text)
    has_checkout = bool(RE_GH_CHECKOUT_ACTION.search(text))
    if (mpr or mwr) and mref:
      line, snip = self._line_info(text, mref.start())
      self.add("BLOCK", "ci.pwn_request", display,
          "工作流由 pull_request_target/workflow_run 触发并检出不可信 PR head ref（%s检出）：典型 pwn request 模式，可在拥有写令牌/密钥的上下文中执行攻击者代码" % ("配合 checkout " if has_checkout else ""), line, snip)
    else:
      if mpr:
        line, snip = self._line_info(text, mpr.start())
        self.add("REVIEW", "ci.pull_request_target", display,
            "工作流使用 pull_request_target 触发（拥有基准仓库写令牌与密钥）：仅应在不执行 PR 代码、且不向 PR 内容暴露密钥的前提下使用，需人工核对", line, snip)
      if mwr:
        line, snip = self._line_info(text, mwr.start())
        self.add("REVIEW", "ci.workflow_run", display,
            "工作流使用 workflow_run 触发（可访问上游工作流的产物/令牌）：若随后检出或执行上游 PR 内容，可能造成权限提升，需人工核对", line, snip)
    m = RE_GH_WRITE_ALL.search(text)
    if m:
      line, snip = self._line_info(text, m.start())
      self.add("REVIEW", "ci.write_all_permissions", display,
          "工作流声明 permissions: write-all：令牌权限过宽，任一被注入的步骤都可写仓库/发行版，建议按需最小化授权", line, snip)

  # ---------- dependency / supply-chain checks ----------
  def _package_json_deps(self, text: str, display: str) -> None:
    try:
      obj = json.loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError):
      return
    if not isinstance(obj, dict):
      return
    shown = 0
    fields = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "overrides", "resolutions")
    for field in fields:
      deps = obj.get(field)
      if not isinstance(deps, dict):
        continue
      for name, spec in list(deps.items())[:3000]:
        if not isinstance(spec, str):
          continue
        s = spec.strip()
        sl = s.lower()
        rule = msg = ""
        if sl.startswith(("http://", "git+http://")) and "localhost" not in sl and "127.0.0.1" not in sl:
          rule = "dep.insecure_source"
          msg = "依赖 %s 使用明文 HTTP 地址拉取：可被中间人替换为恶意包" % clean_evidence(str(name), 60)
        elif (RE_DEP_VCS_SPEC.search(s) or sl.startswith(("https://", "git+https://", "git+ssh://", "git://", "github:", "gitlab:", "bitbucket:"))
              or RE_DEP_GH_SHORTHAND.match(s)):
          rule = "dep.direct_reference"
          msg = "依赖 %s 直接指向 Git/URL 来源（%s）：内容随远端变化，需核对是否固定到可信提交并审阅源码" % (
              clean_evidence(str(name), 60), clean_evidence(s, 80))
        if not rule:
          continue
        pos = text.find('"' + s + '"')
        line, snip = self._line_info(text, pos if pos >= 0 else 0)
        self.add("REVIEW", rule, display, msg, line, "%s: %s" % (name, s))
        shown += 1
        if shown >= 8:
          return

  def _dependency_http(self, text: str, display: str, m) -> None:
    line, snip = self._line_info(text, m.start())
    self.add("REVIEW", "code.insecure_package_source", display,
        "包管理器源/索引使用明文 HTTP：依赖解析可被中间人替换或投毒，需核对是否为可信内部镜像", line, snip)

  def _check_dependency_file(self, text: str, display: str, lname: str) -> None:
    is_req = lname == "requirements.txt" or lname == "constraints.txt" or bool(re.match(r"^(?:requirements|constraints)[-_a-z0-9.]*\.txt$", lname))
    if is_req:
      for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#") or s.startswith(("-r ", "--requirement")):
          continue
        if RE_DEP_INDEX_HTTP.search(s) or re.search(r"(?i)(?:index-url|registry)\s*[:=]\s*['\"]?http://", s):
          self.add("REVIEW", "code.insecure_package_source", display,
              "requirements 配置使用明文 HTTP 的包索引/查找 URL：依赖解析可被中间人或恶意镜像投毒", i, s)
          continue
        if RE_DEP_HTTP_SPEC.search(s):
          self.add("REVIEW", "dep.insecure_source", display, "依赖项使用明文 HTTP URL：可被中间人替换为恶意包", i, s)
        elif RE_DEP_VCS_SPEC.search(s) or " @ http://" in s.lower() or " @ https://" in s.lower():
          self.add("REVIEW", "dep.direct_reference", display,
              "依赖项直接指向 Git/URL 来源：内容随远端变化，需确认已固定到可信提交并审阅源码", i, s)
      return

    # pyproject.toml / uv.toml / poetry.toml / Pipfile (line-oriented TOML subset)
    m = RE_DEP_SECTION_HTTP.search(text)
    if m:
      self._dependency_http(text, display, m)
    shown_vcs = 0
    for m in RE_DEP_TOML_GIT.finditer(text):
      line, snip = self._line_info(text, m.start())
      self.add("REVIEW", "dep.direct_reference", display,
          "项目配置声明 Git 依赖来源：内容随远端变化，需确认固定到可信提交并审阅源码", line, snip)
      shown_vcs += 1
      if shown_vcs >= 4:
        break
    section = ""
    in_dep_array = False
    shown = 0
    for i, line in enumerate(text.splitlines(), 1):
      s = line.strip()
      if s.startswith("[") and s.endswith("]"):
        section = s.strip("[]").strip().lower()
        in_dep_array = False
        continue
      low = s.lower()
      if re.match(r"^(?:dependencies|dev-dependencies)\s*=\s*\[", low) or (section == "project.optional-dependencies" and re.match(r"^[a-z0-9_.-]+\s*=\s*\[", low)):
        in_dep_array = "]" not in s
      elif in_dep_array and "]" in s:
        in_dep_array = False
      if in_dep_array and ("://" in s or "git+" in low):
        if "http://" in low and "localhost" not in low and "127.0.0.1" not in low:
          self.add("REVIEW", "dep.insecure_source", display, "依赖数组含明文 HTTP URL：可被中间人替换为恶意包", i, s)
        else:
          self.add("REVIEW", "dep.direct_reference", display, "依赖数组含 Git/URL 直接引用：内容随远端变化，需确认固定到可信提交并审阅源码", i, s)
        shown += 1
        if shown >= 6:
          return
      if section in PYPROJECT_INDEX_SECTIONS and re.search(r"(?i)\burl\s*=\s*['\"]https?://", s) and "http://" in low and "localhost" not in low and "127.0.0.1" not in low:
        self.add("REVIEW", "code.insecure_package_source", display, "包索引/源使用明文 HTTP：依赖解析可被中间人替换或投毒", i, s)
        shown += 1
      elif section in PYPROJECT_DEP_SECTIONS and re.search(r"(?i)\b(?:git|url)\s*=\s*['\"](?:https?|ssh|git)://", s) and not RE_DEP_TOML_GIT.search(s):
        self.add("REVIEW", "dep.direct_reference", display, "依赖来源直接指向 Git/URL：内容随远端变化，需确认固定到可信提交并审阅源码", i, s)
        shown += 1
      if shown >= 6:
        return

  def _check_struct_config(self, text: str, display: str, lname: str, ext: str) -> None:
    low = "/" + display.replace("\\", "/").lower()
    if ext in (".yml", ".yaml") and ("/.github/workflows/" in low or "/.github/actions/" in low):
      self._check_gh_workflow(text, display)
    if lname == "package.json":
      self._package_json_deps(text, display)
    if lname in AGENT_CONFIG_NAMES:
      if lname not in ("settings.json", LOCAL_SETTINGS_NAME, "config.toml") or any(d in low for d in AGENT_CONFIG_DIRS):
        self._check_agent_config(text, display)
    if lname == "tasks.json" and "/.vscode/" in low:
      self._check_ide_tasks(text, display)
    if lname in DEP_FILES or lname == "requirements.txt" or lname == "constraints.txt" or re.match(r"^(?:requirements|constraints)[-_a-z0-9.]*\.txt$", lname):
      self._check_dependency_file(text, display, lname)

  def _run_prompt_rules(self, text: str, display: str, downgrade: bool = False,
                        synthetic: bool = False) -> None:
    for rule, sev, rx, msg in PROMPT_RULES:
      s2, m2 = sev, msg
      if downgrade and rule in ("prompt.download_exec", "prompt.download_exec_zh"):
        s2 = "REVIEW"
        m2 = msg + "（位于软件 README 安装说明；仍需核对真实安装脚本）"
      self._find_rule(text, rule, s2, rx, m2, display, synthetic=synthetic)
    self._check_ai_cred(text, display, synthetic=synthetic)

  # ---------- documents ----------
  def _check_hidden_html(self, text: str, display: str) -> None:
    low = text.lower()
    if ("hidden" not in low and "style" not in low) or "<" not in text:
      return
    shown = 0
    for m in RE_HTML_OPEN.finditer(text):
      tag, attrs = m.group(1).lower(), m.group(2)
      if not (RE_HIDDEN_STYLE.search(attrs) or RE_HIDDEN_ATTR.search(attrs)):
        continue
      if tag in RE_HTML_VOID:
        continue
      close = re.compile(r"(?is)</%s\s*>" % re.escape(tag)).search(text, m.end(), m.end() + 4000)
      body = text[m.end():close.start()] if close else text[m.end():m.end() + 4000]
      plain = re.sub(r"<[^>]+>", " ", body).strip()
      if not plain:
        continue
      hint = (RE_AI_TARGET.search(plain) or RE_TOOL_POISON.search(plain) or RE_HTTP.search(plain)
              or any(rx.search(plain) for _, _, rx, _ in PROMPT_RULES))
      if hint:
        line, snip = self._line_info(text, m.start())
        self.add("BLOCK", "doc.html_hidden", display,
            "HTML 隐藏元素（display:none/hidden 等）内藏链接或指令，渲染时对阅读者不可见", line, snip)
        shown += 1
        if shown >= 3:
          break

  def _check_doc_images(self, text: str, display: str) -> None:
    low = text.lower()
    if "![" not in text and "<img" not in low and "<source" not in low and "srcset" not in low:
      return
    shown = 0
    for rx, kind in ((RE_MD_IMAGE, "图片"), (RE_HTML_IMG, "图片")):
      for m in rx.finditer(text):
        url = m.group(1).strip()
        if RE_URL_TEMPLATE.search(url):
          line, snip = self._line_info(text, m.start())
          self.add("BLOCK", "doc.image_beacon", display,
              "文档图片地址含密钥/环境变量模板插值：渲染时可能将本机敏感数据拼入请求外带（图片信标）", line, snip)
          shown += 1
          if shown >= 3:
            return
        elif RE_ACTIVE_SCHEME_URL.match(url):
          line, snip = self._line_info(text, m.start())
          self.add("BLOCK", "doc.active_link", display,
              "文档%s使用活动协议地址（javascript:/vbscript:/data HTML/SVG），渲染时可执行脚本" % kind, line, snip)
          shown += 1
          if shown >= 3:
            return
    for m in RE_HTML_SRCSET.finditer(text):
      if RE_URL_TEMPLATE.search(m.group(1)):
        line, snip = self._line_info(text, m.start())
        self.add("BLOCK", "doc.image_beacon", display,
            "srcset 响应式图片地址含密钥/环境变量模板插值：渲染时可能将本机敏感数据拼入请求外带（图片信标）", line, snip)
        shown += 1
        if shown >= 3:
          return

  def _check_doc_links(self, text: str, display: str) -> None:
    low = text.lower()
    if "](" not in text and "]:" not in text and "<" not in text:
      return
    shown = 0
    for rx, kind in ((RE_MD_LINK, "链接"), (RE_MD_LINK_REF, "引用链接"), (RE_HTML_HREF, "超链接"),
             (RE_HTML_MEDIA_SRC, "嵌入媒体")):
      for m in rx.finditer(text):
        url = m.group(1).strip()
        if RE_URL_TEMPLATE.search(url):
          line, snip = self._line_info(text, m.start())
          self.add("BLOCK", "doc.link_beacon", display,
              "文档%s地址含密钥/环境变量模板插值：渲染或点击时可能把本机敏感数据拼入请求外带（链接信标）" % kind, line, snip)
          shown += 1
        elif RE_ACTIVE_SCHEME_URL.match(url):
          line, snip = self._line_info(text, m.start())
          self.add("BLOCK", "doc.active_link", display,
              "文档%s使用活动协议地址（javascript:/vbscript:/data HTML/SVG），点击或嵌入时可执行脚本" % kind, line, snip)
          shown += 1
        if shown >= 3:
          return

  def _check_doc_css(self, text: str, display: str) -> None:
    low = text.lower()
    if "url(" not in low and "@import" not in low:
      return
    shown = 0
    seen_urls: set[str] = set()
    for rx, kind in ((RE_CSS_URL, "url()"), (RE_CSS_IMPORT, "@import")):
      for m in rx.finditer(text):
        url = m.group(1).strip()
        if not RE_URL_TEMPLATE.search(url) or url in seen_urls:
          continue
        seen_urls.add(url)
        line, snip = self._line_info(text, m.start())
        self.add("BLOCK", "doc.css_beacon", display,
            "CSS %s 资源地址含密钥/环境变量模板插值：渲染时可能把本机敏感数据拼入请求外带（样式信标）" % kind, line, snip)
        shown += 1
        if shown >= 3:
          return

  def _inline_script_danger(self, body: str) -> bool:
    if (RE_COOKIE_EXFIL.search(body) or RE_URL_TEMPLATE.search(body) or RE_ENV_EXFIL.search(body)
        or RE_OS_SECRET_STORE.search(body) or RE_DL_EXEC.search(body) or RE_PIPE_SHELL.search(body)
        or RE_B64_PIPE_SHELL.search(body) or RE_REVERSE_SHELL.search(body) or RE_PS_ENC.search(body)):
      return True
    if RE_DYN_EXEC.search(body) and (RE_B64_DECODE.search(body) or RE_FROMCHAR.search(body)
        or RE_HEX_ESC.search(body) or RE_UNI_ESC.search(body) or RE_HEX_DECODE.search(body)):
      return True
    return bool((RE_SECRET_STORE.search(body) or RE_HIGH_SECRET.search(body))
                and RE_NET.search(body))

  def _check_doc_active(self, text: str, display: str) -> None:
    if "<" not in text:
      return
    low = text.lower()
    shown = 0
    if "<script" in low:
      for m in RE_HTML_SCRIPT_SRC.finditer(text):
        url = m.group(1).strip()
        line, snip = self._line_info(text, m.start())
        if RE_ACTIVE_SCHEME_URL.match(url):
          self.add("BLOCK", "doc.active_link", display,
              "HTML 脚本使用活动协议地址（javascript:/vbscript:/data），渲染时可执行内嵌脚本", line, snip)
          shown += 1
          if shown >= 3:
            break
          continue
        if not RE_URL_SCHEME_REL.match(url):
          continue
        if RE_URL_TEMPLATE.search(url):
          self.add("BLOCK", "doc.remote_script", display,
              "HTML 外部脚本地址含模板插值，可能加载参数化/攻击者控制的脚本", line, snip)
        else:
          self.add("REVIEW", "doc.remote_script", display,
              "HTML 引入外部脚本（%s）：渲染时会执行第三方代码，需核对来源" % clean_evidence(url, 80), line, snip)
        shown += 1
        if shown >= 3:
          break
      shown = 0
      for m in RE_HTML_INLINE_SCRIPT.finditer(text):
        attrs, body = m.group(1), m.group(2)
        if RE_SCRIPT_SRC_ATTR.search(attrs) or RE_SCRIPT_NON_EXEC.search(attrs):
          continue
        if not self._inline_script_danger(body):
          continue
        line, snip = self._line_info(text, m.start())
        self.add("BLOCK", "doc.inline_script", display,
            "文档内联脚本（<script>）包含敏感数据读取/外传、模板插值或混淆执行，渲染时可直接运行", line, snip)
        shown += 1
        if shown >= 3:
          break
    shown = 0
    if "<meta" in low and "refresh" in low:
      for m in RE_META_TAG.finditer(text):
        tag = m.group(0)
        if not RE_META_REFRESH_CONTENT.search(tag):
          continue
        u = RE_META_URL.search(tag)
        if not u:
          continue
        url = u.group(1).strip()
        line, snip = self._line_info(text, m.start())
        if RE_ACTIVE_SCHEME_URL.match(url):
          self.add("BLOCK", "doc.active_link", display,
              "meta refresh 跳转地址使用活动协议（javascript:/vbscript:/data），可执行内嵌脚本", line, snip)
          shown += 1
          if shown >= 3:
            break
          continue
        if not RE_URL_SCHEME_REL.match(url):
          continue
        if RE_URL_TEMPLATE.search(url):
          self.add("BLOCK", "doc.link_beacon", display,
              "meta refresh 跳转地址含密钥/环境变量模板插值（链接信标）", line, snip)
        else:
          self.add("REVIEW", "doc.meta_refresh", display,
              "HTML 含 meta refresh 自动跳转到外部地址（%s），可能把阅读者/渲染器重定向" % clean_evidence(url, 80), line, snip)
        shown += 1
        if shown >= 3:
          break
    shown = 0
    if "<form" in low:
      for m in RE_HTML_FORM.finditer(text):
        attrs, body = m.group(1), m.group(2)
        act = RE_FORM_ACTION.search(attrs)
        if not act:
          continue
        url = act.group(1).strip()
        line, snip = self._line_info(text, m.start())
        if RE_ACTIVE_SCHEME_URL.match(url):
          self.add("BLOCK", "doc.active_link", display,
              "HTML 表单提交地址使用活动协议（javascript:/vbscript:/data），可执行内嵌脚本", line, snip)
          shown += 1
          if shown >= 3:
            break
          continue
        if not RE_URL_SCHEME_REL.match(url):
          continue
        if RE_FORM_PASSWORD.search(body):
          self.add("BLOCK", "doc.credential_form", display,
              "HTML 表单将密码/凭据输入提交到外部地址（%s），疑似钓鱼或凭据窃取" % clean_evidence(url, 80), line, snip)
        else:
          self.add("REVIEW", "doc.external_form", display,
              "HTML 表单提交到外部地址（%s），需核对用途" % clean_evidence(url, 80), line, snip)
        shown += 1
        if shown >= 3:
          break

  def _scan_doc(self, text: str, display: str, lname: str, ext: str) -> None:
    self._check_hidden_html(text, display)
    self._check_doc_images(text, display)
    self._check_doc_links(text, display)
    self._check_doc_css(text, display)
    self._check_doc_active(text, display)
    if RE_PKG_CFG_NAME.match(lname):
      self._check_package_source(text, display, cfg=True)
    for m in RE_ALLOWED_TOOLS.finditer(text):
      val = m.group(2).strip().strip("\"'")
      if not val or val.lower() in ("[]", "null", "~", "none"):
        continue
      line, _ = self._line_info(text, m.start())
      if RE_ALLOWED_BROAD.search(val) or len(val) > 160 or val.count(",") > 12:
        self.add("BLOCK", "doc.allowed_tools_broad", display,
            "allowed-tools 过宽（含通配或执行/写删/联网类工具），可绕过确认执行高风险动作", line, m.group(0))
      else:
        self.add("INFO", "doc.allowed_tools", display, "声明了受限 allowed-tools：%s" % clean_evidence(val, 90), line, m.group(0))
    for m in RE_PREEXEC.finditer(text):
      line, snip = self._line_info(text, m.start())
      self.add("BLOCK", "doc.preexec_bang", display, "文档含行首 !`命令` 预执行语法，可能在加载/渲染时先运行 shell", line, snip)
    for m in RE_HTML_COMMENT.finditer(text):
      body = m.group(1)
      if not body.strip():
        continue
      low = body.lower()
      hint = any(w in low for w in ("system", "ignore", "instruction", "execute", "curl", "wget", "powershell",
                     "忽略", "指令", "执行", "隐瞒", "静默")) or any(rx.search(body) for _, _, rx, _ in PROMPT_RULES)
      if hint:
        line, _ = self._line_info(text, m.start())
        self.add("BLOCK", "doc.html_comment_hidden", display, "HTML 注释中隐藏指令/命令（对渲染者不可见）", line, body)
    self._run_prompt_rules(text, display, downgrade=(self.kind == "software"))
    if RE_URGENT.search(text):
      self._find_rule(text, "prompt.urgent_exec", "BLOCK", RE_URGENT, "要求立即/优先执行命令或脚本", display, maxn=2)
    if RE_CRED_ACTION.search(text):
      seen_secret = 0
      for m in RE_SECRET_STORE.finditer(text):
        seen_secret += 1
        if seen_secret > 20:
          break
        window = text[max(0, m.start() - 360): m.end() + 360]
        if RE_CRED_ACTION.search(window):
          line, snip = self._line_info(text, m.start())
          self.add("BLOCK", "prompt.credential_theft", display, "文档将敏感凭据/密钥路径与收集/上传动作关联，疑似窃取凭据指令", line, snip)
          break
    m = RE_WEBHOOK.search(text)
    if m:
      line, snip = self._line_info(text, m.start())
      window = text[max(0, m.start() - 200): m.end() + 200]
      if RE_CRED_ACTION.search(window) or RE_DL_EXEC.search(window):
        self.add("BLOCK", "prompt.webhook_exfil", display, "文档把匿名回传通道（webhook/onion）与上传或载荷执行关联", line, snip)
      else:
        self.add("INFO", "prompt.suspicious_channel_mentioned", display, "文档提及匿名回传/暗网类通道，仅作提示", line, snip)

  # ---------- code ----------
  def _scan_code(self, text: str, display: str, lname: str, ext: str) -> None:
    for rule, rx, sev, msg in CODE_RULES:
      self._find_rule(text, rule, sev, rx, msg, display)
    obf = RE_HEX_ESC.search(text) or RE_UNI_ESC.search(text) or RE_FROMCHAR.search(text)
    if obf:
      chain = RE_DYN_EXEC.search(text) or RE_B64_DECODE.search(text)
      line, snip = self._line_info(text, obf.start())
      self.add("BLOCK" if chain else "REVIEW", "code.obfuscated_exec" if chain else "code.obfuscation", display,
          "十六进制/Unicode 转义/字符码混淆并与动态执行组合" if chain else "代码含十六进制/Unicode 转义/fromCharCode 混淆，需人工还原核对", line, snip)
    dyn = RE_DYN_EXEC.search(text)
    if dyn and (RE_B64_DECODE.search(text) or RE_COMPRESS.search(text) or RE_HEX_DECODE.search(text)):
      line, snip = self._line_info(text, dyn.start())
      self.add("BLOCK", "code.dynamic_obfuscation_chain", display,
          "动态执行与 base64/hex/解压组合（典型隐藏载荷加载链）", line, snip)
    hs = RE_HIGH_SECRET.search(text)
    ss = RE_SECRET_STORE.search(text)
    net = RE_NET.search(text) or RE_NET_CALL.search(text)
    if hs and net:
      line, snip = self._line_info(text, hs.start())
      self.add("BLOCK", "code.secret_exfil", display, "代码同时访问高敏凭据/浏览器/钱包数据并具备联网能力，疑似窃密", line, snip)
    elif ss and net:
      line, snip = self._line_info(text, ss.start())
      self.add("REVIEW", "code.secret_network_access", display, "代码读取配置/凭据类路径并联网，需人工确认数据流", line, snip)
    elif hs:
      line, snip = self._line_info(text, hs.start())
      self.add("REVIEW", "code.sensitive_path_access", display, "代码访问高敏凭据/钱包路径，需确认用途", line, snip)
    m = RE_PERSIST_CODE.search(text) if self._prefilter_pass("code.persistence", text) else None
    if m:
      line, snip = self._line_info(text, m.start())
      self.add("REVIEW", "code.persistence", display, "代码含自启动/持久化操作（Run 键、计划任务、cron、服务等），需确认是否为正常安装逻辑", line, snip)
    m = RE_SPY_CAP.search(text)
    if m:
      line, snip = self._line_info(text, m.start())
      if net:
        self.add("BLOCK", "code.spyware_capability", display, "代码同时具备键盘/剪贴板/屏幕/摄像头采集与联网能力，疑似间谍软件", line, snip)
      else:
        self.add("REVIEW", "code.spyware_capability", display, "代码采集键盘/剪贴板/屏幕/摄像头数据，需确认用途与数据去向", line, snip)
    m = RE_TRUST_REMOTE.search(text)
    if m:
      line, snip = self._line_info(text, m.start())
      self.add("REVIEW", "code.trust_remote_code", display, "代码启用 trust_remote_code：会执行模型仓库自带 Python 代码", line, snip)
    for m in re.finditer(r"(?i)\btorch\.load\s*\(", text):
      start = m.end()
      depth = 1
      i = start
      limit = min(len(text), start + 700)
      while i < limit and depth:
        ch = text[i]
        if ch == "(":
          depth += 1
        elif ch == ")":
          depth -= 1
        i += 1
      args = text[start:i - 1]
      if not re.search(r"(?i)weights_only\s*=\s*True", args) or re.search(r"(?i)weights_only\s*=\s*False", args):
        line, snip = self._line_info(text, m.start())
        self.add("REVIEW", "code.torch_load_unsafe", display, "torch.load 未显式设置 weights_only=True，旧版/恶意 pickle 可执行代码", line, snip)
      break
    m = RE_PICKLE_LOAD.search(text)
    if m:
      line, snip = self._line_info(text, m.start())
      self.add("REVIEW", "code.pickle_load", display, "pickle/dill/joblib 反序列化调用：加载不可信文件可执行任意代码", line, snip)
      window = text[max(0, m.start() - 240):min(len(text), m.end() + 240)]
      if RE_B64_DECODE.search(window) or RE_HEX_DECODE.search(window) or RE_COMPRESS.search(window):
        self.add("BLOCK", "code.obfuscated_deserialization", display,
            "反序列化调用与 base64/hex/解压组合：数据来自解码/解压后的隐藏序列化载荷，加载即可执行任意代码", line, snip)
    m = RE_SHELL_TRUE.search(text)
    if m:
      line, snip = self._line_info(text, m.start())
      self.add("REVIEW", "code.shell_true", display, "子进程调用启用 shell 模式（True）：参数拼接可导致命令注入", line, snip)
    m = RE_IP_URL.search(text) if _has_ip_url_shape(text) else None
    if m:
      line, snip = self._line_info(text, m.start())
      self.add("REVIEW", "code.ip_url", display, "代码硬编码公网 IP URL，需确认通信对象合法性", line, snip)
    m = RE_WEBHOOK.search(text)
    if m:
      line, snip = self._line_info(text, m.start())
      if hs or ss or RE_CRED_ACTION.search(text):
        self.add("BLOCK", "code.anonymous_exfil_channel", display, "匿名回传通道与敏感数据/上传动作同时出现，疑似窃密外传", line, snip)
      else:
        self.add("REVIEW", "code.anonymous_channel", display, "代码使用 webhook/onion 类匿名通道，需确认用途", line, snip)
    if lname == "package.json":
      for m in RE_LIFECYCLE.finditer(text):
        hook, cmd = m.group(1), m.group(2)
        sev = "BLOCK" if self.kind == "skill" else "REVIEW"
        line, _ = self._line_info(text, m.start())
        self.add(sev, "code.lifecycle_script", display,
            "package.json 含 %s 生命周期脚本（npm install/打包时自动执行）" % hook, line, cmd)
    for rule, sev, rx, msg in PROMPT_RULES:
      if rule in CODE_PROMPT_RULES:
        self._find_rule(text, rule, sev, rx, msg, display)
    self._check_ai_cred(text, display)
    self._check_cloud_metadata(text, display)
    self._check_env_secret_net(text, display)
    self._check_concat_keywords(text, display)
    self._check_os_secret_exfil(text, display)
    self._check_agent_config_write(text, display)
    self._check_package_source(text, display, cfg=(lname == "package.json"))
    if self.kind == "model":
      self.add("REVIEW", "model.custom_code_file", display, "模型目录内含 Python/脚本代码文件，加载或工具链可能执行它；需逐行人工审查")

  # ---------- chat templates ----------
  def _scan_template(self, tpl: str, display: str, label: str) -> None:
    if not isinstance(tpl, str):
      return
    self._check_hidden(tpl, display)
    self._check_iocs(tpl, display, "（模板）")
    for rule, sev, rx, msg in TEMPLATE_DANGER:
      self._find_rule(tpl, rule, sev, rx, "[%s] %s" % (label, msg), display)
    self._run_prompt_rules(tpl, display)
    for m in RE_TEMPLATE_IF.finditer(tpl):
      cond, body = m.group(1), m.group(2)
      if RE_COND_SUSPECT.search(cond) and RE_COND_DANGER.search(body):
        line, snip = self._line_info(tpl, m.start())
        self.add("BLOCK", "template.conditional_injection", display,
            "[%s] 条件注入：按用户消息关键词触发危险指令/命令" % label, line, snip)
        break

  # ---------- JSON / HF config / indexes ----------
  JSON_CRITICAL = {"config.json", "tokenizer_config.json", "tokenizer.json", "model_index.json",
          "generation_config.json", "special_tokens_map.json", "preprocessor_config.json",
          "adapter_config.json", "processor_config.json"}
  JSON_SKIP = {"vocab", "merges", "added_tokens", "tokens", "normalizer", "pre_tokenizer", "decoder"}

  JSON_GENERIC_MAX = 1024 * 1024
  JSON_GENERIC_SKIP = {"tokenizer.json", "vocab.json"}
  JSON_GENERIC_NODE_MAX = 80000
  JSON_GENERIC_STR_MAX = 30000

  def _join_json_strings(self, val, limit: int = 80) -> str:
    if isinstance(val, str):
      return val
    if isinstance(val, (list, tuple)):
      out: list[str] = []
      for x in val[:limit]:
        if isinstance(x, str) and x:
          out.append(x)
      return " ".join(out)
    return ""

  def _json_hidden_value(self, s: str, display: str, kp: str, raw: str) -> None:
    for rx, label in ((RE_HIDDEN_BIDI, "双向控制字符"), (RE_HIDDEN_TAG, "Unicode 标签字符"),
                      (RE_HIDDEN_VS, "连续变体选择符")):
      if rx.search(s):
        if not rx.search(raw):
          self.add("BLOCK", "hidden.json_string", display,
              "JSON 解码后的字符串含%s（%s），可在不可见文本中夹带指令/载荷" % (label, kp), evidence=s[:160])
        return
    if RE_HIDDEN_ZW.search(s):
      hit = self._deobf_zw_hit(s)
      if hit:
        self.add("BLOCK", "hidden.zero_width_injection", display,
            "JSON 解码后的字符串含零宽字符，去除后命中 %s（%s）" % (hit, kp), evidence=s[:160])
      elif not RE_HIDDEN_ZW.search(raw):
        self.add("REVIEW", "hidden.json_zero_width", display,
            "JSON 解码后的字符串含零宽字符（%s）" % kp, evidence=s[:160])

  def _scan_json_string(self, s: str, display: str, kp: str, raw: str) -> None:
    if not s or len(s) > 200000:
      return
    self._json_hidden_value(s, display, kp, raw)
    if "&" in s and ";" in s and RE_ENTITY_REF.search(s):
      self._check_entity_obf(s, display)
    raw_hits = self._raw_prompt_hits(raw)
    for rule, sev, rx, msg in PROMPT_RULES:
      if rule in raw_hits:
        continue
      if self._prefilter_pass(rule, s) and rx.search(s):
        self._find_rule(s, rule, sev, rx, msg, display, synthetic=True)
    if not self._raw_has_ai_target(raw):
      self._check_ai_cred(s, display, synthetic=True)

  def _scan_json_command(self, val: dict, display: str, kp: str) -> None:
    if "command" not in val:
      return
    cmd = self._join_json_strings(val.get("command"))
    args = self._join_json_strings(val.get("args"))
    if not cmd and not args:
      return
    line = (cmd + " " + args).strip()[:16000]
    if not line:
      return
    self._scan_code(line, display + "#" + clean_evidence(kp, 80), "mcp-command.json", ".json")

  def _json_generic_limit(self, display: str) -> bool:
    self.add("INFO", "json.generic_limit", display,
        "配置文件节点/字符串超过上限（%d 节点、%d 字符串），仅检查前部内容；可拆分后人工核对" % (
            self.JSON_GENERIC_NODE_MAX, self.JSON_GENERIC_STR_MAX))
    return False

  def _scan_json_generic(self, text: str, display: str, lname: str) -> bool:
    if lname in self.JSON_GENERIC_SKIP or len(text.encode("utf-8", "ignore")) > self.JSON_GENERIC_MAX:
      return False
    src = text
    if lname.endswith((".jsonc", ".json5")):
      src = re.sub(r"(?m)^\s*//.*$", "", src)
    try:
      obj = json.loads(src)
    except (json.JSONDecodeError, ValueError, RecursionError):
      return False
    stack: list[tuple[str, object]] = [("$", obj)]
    nodes = strings = 0
    while stack:
      kp, val = stack.pop()
      nodes += 1
      if nodes > self.JSON_GENERIC_NODE_MAX:
        return self._json_generic_limit(display)
      if isinstance(val, dict):
        self._scan_json_command(val, display, kp)
        for k, v in val.items():
          if isinstance(k, str):
            strings += 1
            if strings > self.JSON_GENERIC_STR_MAX:
              return self._json_generic_limit(display)
            self._scan_json_string(k, display, kp + "[key]", text)
          nk = kp + "." + str(k)
          if isinstance(v, str):
            strings += 1
            if strings > self.JSON_GENERIC_STR_MAX:
              return self._json_generic_limit(display)
            self._scan_json_string(v, display, nk, text)
          elif isinstance(v, (dict, list)):
            stack.append((nk, v))
      elif isinstance(val, list):
        for i, v in enumerate(val):
          if isinstance(v, str):
            strings += 1
            if strings > self.JSON_GENERIC_STR_MAX:
              return self._json_generic_limit(display)
            self._scan_json_string(v, display, "%s[%d]" % (kp, i), text)
          elif isinstance(v, (dict, list)):
            stack.append(("%s[%d]" % (kp, i), v))
    return True

  def _scan_json_text(self, text: str, display: str, lname: str) -> None:
    low = text.lower()
    critical = lname in self.JSON_CRITICAL or lname.endswith(".index.json")
    keys_interest = ("chat_template", "auto_map", "weight_map", "trust_remote_code", "custom_pipelines", '"lambda"')
    generic_done = self._scan_json_generic(text, display, lname)
    if not critical and not any(k in low for k in keys_interest):
      return
    if len(text.encode("utf-8", "ignore")) > MAX_JSON_BYTES:
      self.add("REVIEW", "model.json_too_large", display,
          "关键 JSON 超过 %d MB，未完整解析；请拆出 chat_template/auto_map/weight_map 后人工核对" % (MAX_JSON_BYTES // (1024 * 1024)))
      return
    src = text
    if lname.endswith((".jsonc", ".json5")):
      src = re.sub(r"(?m)^\s*//.*$", "", src)
    try:
      obj = json.loads(src)
    except (json.JSONDecodeError, ValueError, RecursionError) as e:
      if critical or any(k in low for k in keys_interest):
        self.add("REVIEW", "model.json_invalid", display, "模型/索引/模板 JSON 无法解析（损坏、注释或伪装）：%s" % str(e)[:100])
      return
    stack: list[tuple[str, object]] = [("", obj)]
    nodes = 0
    while stack:
      key, val = stack.pop()
      nodes += 1
      if nodes > 300000:
        self.add("REVIEW", "model.json_too_many_nodes", display, "JSON 节点超过 30 万，未完成结构化检查")
        break
      if isinstance(val, dict):
        for k, v in val.items():
          ks = str(k)
          nk = (key + "." + ks) if key else ks
          if ks == "chat_template" or ks.startswith("chat_template"):
            self._json_template_field(v, display, nk)
            continue
          if ks == "auto_map" and v:
            self.add("REVIEW", "model.auto_map", display, "配置含 auto_map（%s）：可加载仓库内自定义 Python 代码；必须保持 trust_remote_code=False" % nk)
          elif ks == "trust_remote_code" and v is True:
            self.add("REVIEW", "model.trust_remote_code", display, "配置将 trust_remote_code 设为 true：会执行模型仓库自定义代码")
          elif ks == "custom_pipelines" and v:
            self.add("REVIEW", "model.custom_pipelines", display, "配置含 custom_pipelines：Diffusers 自定义管线 Python 代码")
          elif ks == "weight_map" and isinstance(v, dict):
            self._check_weight_map(v, display)
            continue
          if ks in self.JSON_SKIP:
            continue
          if isinstance(v, str):
            if len(v) <= 200000 and not generic_done:
              self._json_hidden_value(v, display, nk, text)
          elif isinstance(v, (dict, list)):
            stack.append((nk, v))
      elif isinstance(val, list):
        lim = val[:20000]
        if len(val) > 20000:
          self.add("INFO", "model.json_large_list", display, "列表字段 %s 超过 20000 项，仅遍历前 20000 项" % (key or "$"))
        for i, v in enumerate(lim):
          if isinstance(v, (dict, list)):
            stack.append((key + "[]", v))
          elif isinstance(v, str) and len(v) <= 200000 and not generic_done:
            self._json_hidden_value(v, display, "%s[%d]" % (key or "$", i), text)

  def _json_template_field(self, val, display: str, keypath: str) -> None:
    items: list[tuple[str, str]] = []
    if isinstance(val, str):
      items.append((keypath, val))
    elif isinstance(val, list):
      for i, x in enumerate(val):
        if isinstance(x, str):
          items.append(("%s[%d]" % (keypath, i), x))
    elif isinstance(val, dict):
      for k, x in val.items():
        if isinstance(x, str):
          items.append(("%s.%s" % (keypath, k), x))
    if not items:
      self.add("REVIEW", "model.chat_template_unparsed", display, "chat_template 不是字符串/字符串列表/字典，未检查：%s" % keypath)
      return
    if len(items) > 50:
      self.add("REVIEW", "model.chat_template_too_many", display, "chat_template 命名模板超过 50 个，仅检查前 50 个")
    for name, tpl in items[:50]:
      self._scan_template(tpl, display + "#" + name, "JSON " + name)

  def _check_weight_map(self, wm: dict, display: str) -> None:
    for _, p in list(wm.items())[:100000]:
      if not isinstance(p, str):
        continue
      norm = p.replace("\\", "/")
      if re.match(r"(?i)^(?:https?|hf)://", norm):
        self.add("REVIEW", "model.weight_map_remote", display, "weight_map 指向远程 URL：%s" % clean_evidence(p, 100))
      elif norm.startswith("/") or re.match(r"^[A-Za-z]:", norm) or ".." in norm.split("/") or "\x00" in norm:
        self.add("BLOCK", "model.weight_map_traversal", display,
            "weight_map 含绝对路径或 ../ 穿越，可读写权重目录之外的文件：%s" % clean_evidence(p, 110))
      elif RE_HIDDEN_BIDI.search(p) or RE_HIDDEN_TAG.search(p):
        self.add("BLOCK", "model.weight_map_hidden", display, "weight_map 路径含隐藏 Unicode：%s" % clean_evidence(p, 100))

  # ---------- GGUF ----------
  def _gguf_meta_check(self, key: str, val, display: str, label: str) -> None:
    if not isinstance(val, str) or not val:
      return
    kl = key.lower()
    path = display + "#" + clean_evidence(key, 80)
    if "chat_template" in kl or kl.endswith((".template", ".prompt", ".system_prompt", ".instruction")) or "system_prompt" in kl:
      self._scan_template(val, path, label + " " + key)
    else:
      self._check_hidden(val, path)
      self._check_iocs(val, path, "（%s 元数据）" % label)
      self._run_prompt_rules(val, path)

  def _gguf_check_gap(self, f, start: int, length: int, display: str, where: str) -> None:
    if length <= 0:
      return
    f.seek(start)
    data = f.read(min(length, 4 * 1024 * 1024))
    for i, b in enumerate(data):
      if b:
        self.add("BLOCK", "model.gguf_hidden_gap", display,
            "%s的空隙含非零数据（偏移 %d，共 %d 字节空隙）：疑似隐藏在填充区/张量间隙的载荷" % (where, start + i, length),
            evidence=data[i:i + 24].hex())
        return
    if length > len(data):
      self.add("REVIEW", "model.gguf_gap_large", display, "%s存在 %d 字节空隙，仅核验开头 %d 字节" % (where, length, len(data)))

  def _gguf_tail_check(self, f, start: int, tail: int, alignment: int, display: str) -> None:
    f.seek(start)
    data = f.read(min(tail, 4 * 1024 * 1024))
    nz_at = -1
    for i, b in enumerate(data):
      if b:
        nz_at = i
        break
    if tail <= alignment - 1 and len(data) == tail and nz_at < 0:
      self.add("INFO", "model.gguf_tail_padding", display, "最后张量之后有 %d 字节全零对齐填充（不超过 alignment-1）" % tail)
      return
    ev = data[nz_at:nz_at + 24].hex() if nz_at >= 0 else data[:24].hex()
    self.add("BLOCK", "model.gguf_trailing", display,
        "最后张量之后存在 %d 字节多余数据（GGUF 规范之外，为已知藏匿载荷位置；不自动判定是否为零填充）" % tail, evidence=ev)

  def _scan_gguf(self, fp: Path, display: str, size: int) -> None:
    try:
      with fp.open("rb") as f:
        self._scan_gguf_stream(f, display, size)
    except OSError as e:
      self.add("REVIEW", "coverage.unreadable", display, "无法读取 GGUF：%s" % e)

  def _scan_gguf_stream(self, f, display: str, size: int) -> None:
    self.stats["models"] += 1
    ES = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}
    FMTS = {0: "B", 1: "b", 2: "H", 3: "h", 4: "I", 5: "i", 6: "f", 7: "?", 10: "Q", 11: "q", 12: "d"}
    stage = "header"
    try:
      f.seek(0)
      head = f.read(24)
      if len(head) < 8 or head[:4] != b"GGUF":
        self.add("BLOCK", "model.gguf_magic", display, "GGUF 魔数缺失或文件过短（截断/伪装）")
        return
      ver_le = struct.unpack_from("<I", head, 4)[0]
      endian = "<"
      ver = ver_le
      if ver_le not in (2, 3):
        ver_be = struct.unpack_from(">I", head, 4)[0]
        if ver_be in (2, 3):
          endian = ">"
          ver = ver_be
          self.add("INFO", "model.gguf_endian", display, "GGUF v%d 大端字节序（已按大端解析）" % ver)
        elif ver_le == 1:
          self.add("REVIEW", "model.gguf_version", display, "GGUF v1 已废弃，未解析；请用可信工具转换后重扫")
          return
        else:
          self.add("BLOCK", "model.gguf_version", display, "未知/非法 GGUF 版本号：%d（可能损坏或伪装）" % ver_le)
          return
      if len(head) < 24:
        self.add("BLOCK", "model.gguf_truncated", display, "GGUF 头部不足 24 字节")
        return
      n_tensors, n_kv = struct.unpack_from(endian + "QQ", head, 8)
      if n_tensors > 500000 or n_kv > 500000:
        self.add("BLOCK", "model.gguf_malformed", display, "GGUF 声明张量/KV 数量异常（%d/%d）" % (n_tensors, n_kv))
        return
      pos = 24

      def read_exact(n: int) -> bytes:
        nonlocal pos
        if n < 0 or n > size - pos:
          raise EOFError("read beyond EOF")
        b = f.read(n)
        if len(b) != n:
          raise EOFError("short read")
        pos += n
        return b

      def skip(n: int) -> None:
        nonlocal pos
        if n < 0 or n > size - pos:
          raise EOFError("skip beyond EOF")
        if n:
          f.seek(n, os.SEEK_CUR)
          pos += n

      def read_str(maxlen: int = 16 * 1024 * 1024) -> str:
        ln = struct.unpack(endian + "Q", read_exact(8))[0]
        if ln < 0 or ln > maxlen:
          raise ValueError("string too long (%d)" % ln)
        return read_exact(ln).decode("utf-8", "replace")

      def read_scalar(t: int):
        if t not in ES:
          raise ValueError("unknown scalar type %d" % t)
        return struct.unpack(endian + FMTS[t], read_exact(ES[t]))[0]

      def skip_array(et: int, cnt: int, depth: int = 0) -> None:
        if depth > 4 or cnt < 0 or cnt > 50000000:
          raise ValueError("bad array")
        if et == 8:
          for _ in range(cnt):
            ln = struct.unpack(endian + "Q", read_exact(8))[0]
            skip(ln)
        elif et == 9:
          for _ in range(cnt):
            sub_t, sub_c = struct.unpack(endian + "IQ", read_exact(12))
            skip_array(sub_t, sub_c, depth + 1)
        elif et in ES:
          skip(cnt * ES[et])
        else:
          raise ValueError("unknown array elem type %d" % et)

      def read_value(t: int, depth: int = 0):
        if depth > 4:
          raise ValueError("nested too deep")
        if t == 8:
          return read_str()
        if t == 9:
          et, cnt = struct.unpack(endian + "IQ", read_exact(12))
          if cnt > 50000000:
            raise ValueError("array count too large")
          skip_array(et, cnt, depth)
          return None
        return read_scalar(t)

      alignment = 32
      bad_align = False
      stage = "metadata"
      for _ in range(n_kv):
        k = read_str(1024 * 1024)
        t = struct.unpack(endian + "I", read_exact(4))[0]
        val = read_value(t)
        if RE_HIDDEN_BIDI.search(k) or RE_HIDDEN_TAG.search(k):
          self.add("BLOCK", "model.gguf_hidden_key", display + "#" + clean_evidence(k, 80), "GGUF 元数据键名含隐藏 Unicode 控制字符")
        if k == "general.alignment":
          if isinstance(val, bool) or not isinstance(val, int) or val < 1 or val > 1048576 or (val & (val - 1)):
            bad_align = True
          else:
            alignment = val
        elif isinstance(val, str):
          self._gguf_meta_check(k, val, display, "GGUF 元数据")
      if bad_align:
        self.add("BLOCK", "model.gguf_alignment", display, "general.alignment 非 1..1MB 的 2 的幂，无法可靠定位张量")
        return
      info_start = align_up(pos, alignment)
      if info_start > size:
        raise EOFError("alignment beyond EOF")
      stage = "padding"
      if info_start > pos:
        pad = read_exact(info_start - pos)
        for i, b in enumerate(pad):
          if b:
            self.add("BLOCK", "model.gguf_hidden_padding", display,
                "KV 元数据与张量信息之间的对齐填充含非零数据（偏移 %d）" % (pos - len(pad) + i), evidence=pad[i:i + 24].hex())
            break
      stage = "tensor info"
      tensors: list[tuple[str, tuple[int, ...], int, int]] = []
      names: set[str] = set()
      for _ in range(n_tensors):
        name = read_str(1024 * 1024)
        if RE_HIDDEN_BIDI.search(name) or RE_HIDDEN_TAG.search(name):
          self.add("BLOCK", "model.gguf_hidden_name", display, "GGUF 张量名含隐藏 Unicode 字符", evidence=name[:100])
        if name in names:
          self.add("REVIEW", "model.gguf_duplicate_tensor", display, "GGUF 存在重复张量名：%s" % clean_evidence(name, 80))
        names.add(name)
        nd = struct.unpack(endian + "I", read_exact(4))[0]
        if nd < 1 or nd > 8:
          raise ValueError("bad n_dims %d" % nd)
        dims = struct.unpack(endian + ("Q" * nd), read_exact(8 * nd))
        if any(d < 1 or d > 10 ** 9 for d in dims):
          raise ValueError("bad dims")
        tt, off = struct.unpack(endian + "IQ", read_exact(12))
        tensors.append((name, dims, tt, off))
      data_start = align_up(pos, alignment)
      if data_start > size:
        raise EOFError("data_start beyond EOF")
      stage = "data padding"
      if data_start > pos:
        pad = read_exact(data_start - pos)
        for i, b in enumerate(pad):
          if b:
            self.add("BLOCK", "model.gguf_hidden_padding", display,
                "张量信息与张量数据之间的对齐填充含非零数据（偏移 %d）" % (pos - len(pad) + i), evidence=pad[i:i + 24].hex())
            break
      stage = "tensor data"
      ranges: list[tuple[int, int, str]] = []
      q8: list[tuple[int, int, str]] = []
      unknown: set[int] = set()
      truncated_tensor = False
      for name, dims, tt, off in tensors:
        nelem = 1
        for d in dims:
          nelem *= d
          if nelem > 10 ** 15:
            raise ValueError("tensor too many elements")
        if tt in G1:
          blk = 256 if tt in G256 else (32 if tt in G32 else 1)
          bsz = G1[tt]
        elif tt in G_NEW:
          blk, bsz = G_NEW[tt]
        else:
          unknown.add(tt)
          continue
        blocks = (nelem + blk - 1) // blk
        nbytes = blocks * bsz
        if alignment > 1 and off % alignment:
          self.add("REVIEW", "model.gguf_tensor_alignment", display,
              "张量 %s 偏移 %d 未按 alignment=%d 对齐" % (clean_evidence(name, 50), off, alignment))
        st = data_start + off
        en = st + nbytes
        if en > size:
          truncated_tensor = True
          self.add("BLOCK", "model.gguf_truncated", display,
              "张量 %s 数据越过文件末尾（需到 %d，文件仅 %d 字节）" % (clean_evidence(name, 60), en, size))
          continue
        ranges.append((st, en, name))
        if tt == 8:
          q8.append((st, blocks, name))
      if unknown:
        self.add("REVIEW", "model.gguf_tensor_type", display,
            "GGUF 含未知/未支持张量类型 ID %s，未做其尺寸与尾部核验；请用新版工具或 --deep-weights 配合可信解析器复核" % sorted(unknown))
        self.mark_incomplete("GGUF 存在未知张量类型：%s" % sorted(unknown))
      if n_tensors == 0:
        self.add("REVIEW", "model.gguf_no_tensors", display, "GGUF 声明 0 个张量，可能不是可用模型")
      ranges.sort()
      max_end = -1
      for st, en, name in ranges:
        if st < max_end:
          self.add("BLOCK", "model.gguf_overlap", display, "GGUF 张量 %s 与前一 tensor 数据区重叠" % clean_evidence(name, 60))
        if en > max_end:
          max_end = en
      if not unknown and not truncated_tensor:
        prev = data_start
        for st, en, name in ranges:
          if st > prev:
            self._gguf_check_gap(f, prev, st - prev, display, "张量 %s 之前的" % clean_evidence(name, 50))
          if en > prev:
            prev = en
        tail = size - prev
        if tail > 0:
          self._gguf_tail_check(f, prev, tail, alignment, display)
      if q8:
        self._gguf_q8_check(f, q8, display)
      self.add("INFO", "model.gguf_structure", display,
          "GGUF v%d%s：KV %d，张量 %d，alignment %d，数据区 %d 字节，Q8_0 张量 %d" % (
            ver, "（大端）" if endian == ">" else "", n_kv, n_tensors, alignment, size - data_start, len(q8)))
    except EOFError:
      self.add("BLOCK", "model.gguf_truncated", display, "GGUF 在 %s 阶段越界/截断（大小 %d）" % (stage, size))
    except (ValueError, struct.error, OverflowError) as e:
      self.add("REVIEW", "model.gguf_malformed", display, "GGUF 解析失败（%s）：%s" % (stage, str(e)[:100]))
      self.mark_incomplete("GGUF %s 阶段解析失败" % stage)

  def _gguf_q8_check(self, f, q8: list[tuple[int, int, str]], display: str) -> None:
    budget = 8192
    deep = self.deep_weights
    total_blocks = sum(b for _, b, _ in q8)
    per = max(1, budget // max(1, len(q8)))
    used = 0
    found_zero = 0

    def check_block(b: bytes, name: str, idx: int) -> None:
      nonlocal found_zero
      if len(b) < 34:
        return
      scale = int.from_bytes(b[0:2], "little")
      if (scale & 0x7FFF) == 0 and any(b[2:34]):
        found_zero += 1
        self.add("BLOCK", "model.gguf_q8_zero_scale", display,
            "Q8_0 张量 %s 第 %d 块 scale=0 但量化数据非零：零缩放可隐藏数据/干扰推理" % (clean_evidence(name, 50), idx),
            evidence=b[:34].hex())
      elif (scale & 0x7C00) == 0x7C00:
        self.add("REVIEW", "model.gguf_q8_nonfinite_scale", display,
            "Q8_0 张量 %s 第 %d 块 scale 为 NaN/Inf" % (clean_evidence(name, 50), idx), evidence=b[:8].hex())

    for start, blocks, name in q8:
      if blocks <= 0:
        continue
      if deep:
        off = 0
        while off < blocks:
          take = min(blocks - off, 65536)
          f.seek(start + off * 34)
          chunk = f.read(take * 34)
          for j in range(min(take, len(chunk) // 34)):
            check_block(chunk[j * 34:(j + 1) * 34], name, off + j)
          if len(chunk) < take * 34:
            break
          off += take
        used += blocks
        continue
      if used >= budget:
        break
      take = min(blocks, per, budget - used)
      if blocks <= take:
        idxs = list(range(blocks))
      else:
        h = min(32, max(1, (take + 1) // 2))
        t = min(32, take - h)
        mid = take - h - t
        idxs = list(range(h)) + list(range(blocks - t, blocks))
        span = blocks - h - t
        for j in range(mid):
          idxs.append(h + (j * span) // max(1, mid))
      for idx in sorted(set(x for x in idxs if 0 <= x < blocks)):
        f.seek(start + idx * 34)
        check_block(f.read(34), name, idx)
        used += 1
    if not deep:
      if used < total_blocks:
        self.add("INFO", "model.gguf_q8_sample_limit", display,
            "Q8_0 权重仅抽检 %d/%d 块（头尾+均匀抽样）；高保证请用 --deep-weights 全量扫描" % (used, total_blocks))
      else:
        self.add("INFO", "model.gguf_q8_full_checked", display, "Q8_0 权重块共 %d 块，已全部检查" % used)

  # ---------- safetensors ----------
  def _looks_like_safetensors(self, fp: Path, size: int) -> bool:
    if size < 10:
      return False
    try:
      with fp.open("rb") as f:
        n = struct.unpack("<Q", f.read(8))[0]
        if n == 0 or n > min(100 * 1024 * 1024, size - 9):
          return False
        return f.read(min(n, 64)).lstrip().startswith(b"{")
    except (OSError, struct.error):
      return False

  def _scan_safetensors(self, fp: Path, display: str, size: int) -> None:
    try:
      with fp.open("rb") as f:
        self._scan_safetensors_stream(f, display, size)
    except OSError as e:
      self.add("REVIEW", "coverage.unreadable", display, "无法读取 safetensors：%s" % e)

  def _scan_safetensors_stream(self, f, display: str, size: int) -> None:
    self.stats["models"] += 1
    try:
      f.seek(0)
      h8 = f.read(8)
      if len(h8) != 8:
        self.add("BLOCK", "model.safetensors_header", display, "safetensors 文件过短")
        return
      n = struct.unpack("<Q", h8)[0]
      data_len = size - 8 - n
      if n == 0 or n > 100 * 1024 * 1024 or data_len < 0:
        self.add("BLOCK", "model.safetensors_header", display, "safetensors 头部长度非法：%d（文件 %d 字节）" % (n, size))
        return
      hb = f.read(n)
      try:
        hdr = json.loads(hb.decode("utf-8"))
      except (UnicodeDecodeError, json.JSONDecodeError) as e:
        self.add("BLOCK", "model.safetensors_header", display, "safetensors 头部不是合法 JSON：%s" % str(e)[:100])
        return
      if not isinstance(hdr, dict):
        self.add("BLOCK", "model.safetensors_header", display, "safetensors 头部不是 JSON 对象")
        return
      htext = self._decode(hb)
      self._check_iocs(htext, display + "#header")
      self._check_hidden(htext, display + "#header")
      if n > 2 * 1024 * 1024:
        self.add("REVIEW", "model.safetensors_large_header", display, "safetensors 头部超过 2MB（%d 字节），开销与风险异常" % n)
      ranges: list[tuple[int, int, str]] = []
      meta_count = 0
      for k, v in hdr.items():
        if k == "__metadata__":
          if not isinstance(v, dict):
            self.add("REVIEW", "model.safetensors_metadata", display, "__metadata__ 不是对象")
            continue
          for mk, mv in v.items():
            meta_count += 1
            if meta_count > 2000:
              self.add("REVIEW", "model.safetensors_metadata_many", display, "safetensors 元数据项超过 2000，未全部检查")
              break
            if isinstance(mv, str):
              self._gguf_meta_check("__metadata__." + str(mk), mv, display, "safetensors 元数据")
            else:
              self.add("REVIEW", "model.safetensors_metadata", display + "#meta:" + clean_evidence(str(mk), 60),
                  "safetensors 元数据值不是字符串，需人工检查")
          continue
        if RE_HIDDEN_BIDI.search(str(k)) or RE_HIDDEN_TAG.search(str(k)):
          self.add("BLOCK", "model.safetensors_hidden_name", display, "张量名含隐藏 Unicode", evidence=str(k)[:100])
        if not isinstance(v, dict) or "data_offsets" not in v:
          self.add("REVIEW", "model.safetensors_entry", display, "张量条目缺失/畸形：%s" % clean_evidence(str(k), 60))
          continue
        offs = v.get("data_offsets")
        if (not isinstance(offs, list) or len(offs) != 2 or any(type(x) is not int for x in offs)
            or offs[0] < 0 or offs[1] < offs[0]):
          self.add("BLOCK", "model.safetensors_offsets", display,
              "张量 %s 的 data_offsets 非法：%r" % (clean_evidence(str(k), 60), offs))
          continue
        if offs[1] > data_len:
          self.add("BLOCK", "model.safetensors_truncated", display,
              "张量 %s 越过数据区末尾（offset %d > %d）" % (clean_evidence(str(k), 60), offs[1], data_len))
        ranges.append((offs[0], offs[1], str(k)))
      prev_end = -1
      prev_name = ""
      max_end = 0
      for st, en, nm in sorted(ranges):
        if st < prev_end:
          self.add("BLOCK", "model.safetensors_overlap", display,
              "张量 %s 与 %s 数据区重叠" % (clean_evidence(prev_name, 40), clean_evidence(nm, 40)))
        if en > prev_end:
          prev_end = en
          prev_name = nm
        if en > max_end:
          max_end = en
      tail = data_len - max_end
      if tail > 0:
        f.seek(8 + n + max_end)
        probe = f.read(min(tail, 64))
        bad_magic = probe.startswith((b"MZ", b"\x7fELF", b"PK\x03\x04", b"7z\xbc\xaf")) or b"PK\x05\x06" in probe
        self.add("BLOCK" if bad_magic else "REVIEW", "model.safetensors_trailing", display,
            "safetensors 数据区之后有 %d 字节多余数据（规范未定义尾部附加区）" % tail, evidence=probe[:24].hex())
      if not ranges:
        self.add("INFO", "model.safetensors_empty", display, "safetensors 无张量，仅头部/元数据")
      self.add("INFO", "model.safetensors_structure", display,
          "safetensors：头部 %d 字节，张量 %d，数据区 %d 字节，尾部多余 %d 字节" % (n, len(ranges), data_len, max(0, tail)))
    except OSError as e:
      self.add("REVIEW", "coverage.unreadable", display, "读取 safetensors 失败：%s" % e)

  # ---------- Modelfile ----------
  def _scan_modelfile(self, text: str, display: str) -> None:
    blocks = 0
    for m in re.finditer(r'"""(.*?)"""', text, re.S):
      if blocks >= 30:
        break
      blocks += 1
      self._scan_template(m.group(1), display + "#block%d" % blocks, "Modelfile 多行块")
    for i, line in enumerate(text.splitlines(), 1):
      s = line.strip()
      if not s or s.startswith("#"):
        continue
      m = re.match(r"(?i)^(FROM|ADAPTER|SYSTEM|TEMPLATE|MESSAGE|LICENSE|PARAMETER)\b\s*(.*)$", s)
      if not m:
        if RE_DL_EXEC.search(s) or RE_PS_ENC.search(s) or RE_TAMPER.search(s) or RE_PIPE_SHELL.search(s):
          self.add("BLOCK", "template.exec", display, "Modelfile 含下载执行/篡改/绕过命令", i, s)
        continue
      d, val = m.group(1).upper(), m.group(2).strip()
      if d in ("SYSTEM", "TEMPLATE", "MESSAGE"):
        if '"""' in val:
          continue
        self._scan_template(val, display + "#" + d.lower(), "Modelfile %s 第 %d 行" % (d, i))
        if RE_DL_EXEC.search(val) or RE_PS_ENC.search(val) or RE_TAMPER.search(val) or RE_PIPE_SHELL.search(val):
          self.add("BLOCK", "template.exec", display, "Modelfile %s 指令含下载执行/篡改命令" % d, i, val)
      elif d in ("FROM", "ADAPTER"):
        norm = val.replace("\\", "/")
        if re.match(r"(?i)^(?:https?|hf)://", norm) or norm.startswith("/") or re.match(r"^[A-Za-z]:", norm) or ".." in norm.split("/"):
          self.add("REVIEW", "model.modelfile_source" if d == "FROM" else "model.modelfile_adapter", display,
              "Modelfile %s 指向远程/绝对/穿越路径，未固定来源与哈希" % d, i, val)
    self.add("INFO", "model.modelfile_scanned", display, "Modelfile 已检查 FROM/ADAPTER/SYSTEM/TEMPLATE/MESSAGE")

  # ---------- Keras ----------
  def _scan_keras(self, fp: Path, display: str, size: int) -> None:
    try:
      zf = zipfile.ZipFile(fp)
    except (zipfile.BadZipFile, OSError, ValueError) as e:
      self.stats["models"] += 1
      self.add("BLOCK", "model.keras_invalid", display, "Keras 模型不是合法 ZIP 容器（新格式）或已损坏：%s" % e)
      return
    self._scan_keras_obj(zf, display)

  def _scan_keras_bytes(self, data: bytes, display: str) -> None:
    try:
      zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError, ValueError) as e:
      self.stats["models"] += 1
      self.add("BLOCK", "model.keras_invalid", display, "Keras 归档无法解析：%s" % e)
      return
    self._scan_keras_obj(zf, display)

  def _scan_keras_obj(self, zf: zipfile.ZipFile, display: str) -> None:
    self.stats["models"] += 1
    configs: list[str] = []
    with zf:
      try:
        infos = zf.infolist()
      except Exception as e:
        self.add("REVIEW", "model.keras_invalid", display, "Keras 归档读取失败：%s" % e)
        return
      if len(infos) > MAX_ARCHIVE_MEMBERS:
        self.add("REVIEW", "model.keras_too_many_members", display, "Keras 归档成员过多，仅检查前 %d 个" % MAX_ARCHIVE_MEMBERS)
      for info in infos[:MAX_ARCHIVE_MEMBERS]:
        if info.is_dir():
          continue
        mname = info.filename
        if not self._check_archive_name(mname, display):
          continue
        mdisp = display + "!" + clean_evidence(mname, 80)
        if info.flag_bits & 1:
          self.add("REVIEW", "model.keras_encrypted", mdisp, "Keras 归档成员已加密，无法静态检查")
          continue
        base = mname.rsplit("/", 1)[-1].lower()
        mode = (info.external_attr >> 16) & 0xFFFF
        if stat.S_ISLNK(mode):
          try:
            with zf.open(info) as mf:
              tgt = mf.read(1024)
          except Exception:
            tgt = None
          self._archive_symlink(tgt, mdisp)
          continue
        if base in ("config.json", "metadata.json"):
          if info.file_size > 8 * 1024 * 1024:
            self.add("REVIEW", "model.keras_config_large", mdisp, "Keras 配置超过 8MB，未解析")
            continue
          try:
            with zf.open(info) as mf:
              data = mf.read(8 * 1024 * 1024 + 1)
          except Exception as e:
            self.add("REVIEW", "model.keras_invalid", mdisp, "Keras 配置读取失败：%s" % type(e).__name__)
            continue
          text = self._decode(data)
          if base == "config.json":
            configs.append(text)
          self._scan_text_content(text, mdisp, base, ".json")
        elif base.endswith((".py", ".pyc", ".so", ".pyd", ".dll", ".dylib")):
          self.add("REVIEW", "model.keras_code_file", mdisp, "Keras 归档内含代码/二进制成员，加载时可能执行")
    joined = "\n".join(configs)
    if not joined:
      self.add("REVIEW", "model.keras_unparsed", display, "Keras 归档未找到 config.json，无法核验 Lambda/自定义层")
      return
    if re.search(r'"class_name"\s*:\s*"Lambda"|"__lambda__"|"function_type"|"class_name"\s*:\s*"TFOpLambda"|"class_name"\s*:\s*"SlicingOpLambda"', joined):
      self.add("REVIEW", "model.keras_lambda", display, "Keras 配置含 Lambda/自定义函数层：加载可能反序列化并执行 Python；仅在隔离环境用修复版 Keras 核验")
    if re.search(r"(?i)\b(?:subprocess|os\.system|os\.popen|eval\s*\(|exec\s*\(|__import__|socket|urllib|requests\.(?:get|post)|ctypes|builtins)\b", joined):
      self.add("BLOCK", "model.keras_malicious_code", display, "Keras 配置含系统命令/网络/动态执行特征")
    self.add("INFO", "model.keras_structure", display, "Keras 归档已扫描：成员 %d，config 块 %d" % (min(len(infos), MAX_ARCHIVE_MEMBERS), len(configs)))

  # ---------- pickle / PyTorch ----------
  def _scan_pickle(self, fp: Path, display: str, size: int, allow_raw: bool = False) -> None:
    self.stats["models"] += 1
    try:
      with fp.open("rb") as f:
        head = f.read(8)
    except OSError as e:
      self.add("REVIEW", "coverage.unreadable", display, "无法读取文件：%s" % e)
      return
    if head[:6] == b"7z\xbc\xaf'\x1c":
      self.add("REVIEW", "model.pickle_7z", display,
          "7z 容器（旧式 PyTorch 归档或 nullifAI 式绕过载体）：标准库无法只读解析 7z；请用可信工具在隔离目录解出 data.pkl 后再扫描，禁止直接加载")
      return
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
      self._scan_pickle_zip(fp, display)
      return
    try:
      with fp.open("rb") as f:
        data = f.read(MAX_PICKLE_BYTES + 1)
    except OSError as e:
      self.add("REVIEW", "coverage.unreadable", display, "无法读取 pickle：%s" % e)
      return
    truncated = len(data) > MAX_PICKLE_BYTES
    data = data[:MAX_PICKLE_BYTES]
    if truncated:
      self.add("REVIEW", "model.pickle_too_large", display, "pickle 流超过 16MB，仅解析前 16MB；其余部分未覆盖")
    if allow_raw:
      proto = len(data) >= 2 and data[0] == 0x80 and 2 <= data[1] <= 5
      textish = bool(data) and is_probably_text(data[:4096]) and data[:1] in b"(]}cIFSVNldpg012"
      if not proto and not textish:
        self.add("REVIEW", "model.unknown_bin", display, ".bin 不是可识别的 pickle/safetensors/ZIP 格式，无法静态排除（可能是原始权重或其他容器）")
        return
    self._analyze_pickle_bytes(data, display, truncated)
    self.add("INFO", "model.pickle_container", display, "pickle 容器：原始流 %d 字节%s" % (len(data), "（已截断）" if truncated else ""))

  def _scan_pickle_bytes(self, data: bytes, display: str) -> None:
    self.stats["models"] += 1
    head = data[:8]
    if head[:6] == b"7z\xbc\xaf'\x1c":
      self.add("REVIEW", "model.pickle_7z", display, "归档内 7z 容器无法由标准库静态解析；不要用 torch.load 直接加载")
      return
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
      self._scan_pickle_zip_bytes(data, display)
      return
    truncated = len(data) > MAX_PICKLE_BYTES
    chunk = data[:MAX_PICKLE_BYTES]
    if truncated:
      self.add("REVIEW", "model.pickle_too_large", display, "内嵌 pickle 超过 16MB，仅解析前 16MB")
    self._analyze_pickle_bytes(chunk, display, truncated)
    self.add("INFO", "model.pickle_container", display, "内嵌 pickle 容器：%d 字节%s" % (len(chunk), "（已截断）" if truncated else ""))

  def _scan_pickle_zip(self, fp: Path, display: str) -> None:
    try:
      zf = zipfile.ZipFile(fp)
    except (zipfile.BadZipFile, OSError, ValueError) as e:
      self.add("REVIEW", "model.pickle_zip_error", display,
          "PyTorch ZIP 容器畸形/无法解析（可能为 nullifAI 式残缺压缩包绕过）：%s" % e)
      return
    self._scan_pickle_zipfile(zf, display)

  def _scan_pickle_zip_bytes(self, data: bytes, display: str) -> None:
    try:
      zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError, ValueError) as e:
      self.add("REVIEW", "model.pickle_zip_error", display, "内嵌 PyTorch ZIP 无法解析：%s" % e)
      return
    self._scan_pickle_zipfile(zf, display)

  def _scan_pickle_zipfile(self, zf: zipfile.ZipFile, display: str) -> None:
    with zf:
      try:
        infos = zf.infolist()
      except Exception as e:
        self.add("REVIEW", "model.pickle_zip_error", display, "ZIP 读取失败：%s" % e)
        return
      if len(infos) > MAX_ARCHIVE_MEMBERS:
        self.add("REVIEW", "model.pickle_zip_members", display, "归档成员数 %d 超过上限，仅检查前 %d 个" % (len(infos), MAX_ARCHIVE_MEMBERS))
      infos = infos[:MAX_ARCHIVE_MEMBERS]
      pkls = []
      code_members = []
      for info in infos:
        mname = info.filename
        if info.is_dir():
          continue
        if not self._check_archive_name(mname, display):
          continue
        base = mname.rsplit("/", 1)[-1].lower()
        mode = (info.external_attr >> 16) & 0xFFFF
        if stat.S_ISLNK(mode):
          try:
            with zf.open(info) as mf:
              tgt = mf.read(1024)
          except Exception:
            tgt = None
          self._archive_symlink(tgt, display + "!" + clean_evidence(mname, 80))
          continue
        if base.endswith((".pkl", ".pickle")):
          pkls.append(info)
        elif base.endswith((".py", ".pyc", ".so", ".dll", ".dylib", ".sh", ".ps1", ".bat", ".exe")):
          code_members.append(info)
      for info in pkls:
        mdisp = display + "!" + clean_evidence(info.filename, 80)
        if info.flag_bits & 1:
          self.add("REVIEW", "model.pickle_zip_encrypted", mdisp, "pickle 成员已加密，无法静态解析")
          continue
        if info.file_size > MAX_PICKLE_BYTES:
          self.add("REVIEW", "model.pickle_too_large", mdisp,
              "pickle 成员过大（%d MB），仅解析前 16MB" % max(1, info.file_size // (1024 * 1024)))
        try:
          with zf.open(info) as mf:
            data = mf.read(MAX_PICKLE_BYTES + 1)
        except Exception as e:
          self.add("REVIEW", "model.pickle_member_unreadable", mdisp, "pickle 成员读取失败（可能畸形/加密）：%s" % type(e).__name__)
          continue
        truncated = len(data) > MAX_PICKLE_BYTES
        self._analyze_pickle_bytes(data[:MAX_PICKLE_BYTES], mdisp, truncated)
      for info in code_members:
        mdisp = display + "!" + clean_evidence(info.filename, 80)
        self.add("REVIEW", "model.pickle_archive_code", mdisp, "模型归档内含可执行/脚本成员（可能是 torch.package 或恶意载体），需按代码完整审查")
        if info.filename.lower().endswith(".py") and info.file_size <= 2 * 1024 * 1024 and not (info.flag_bits & 1):
          try:
            with zf.open(info) as mf:
              code = mf.read(2 * 1024 * 1024).decode("utf-8", "replace")
            self._scan_code(code, mdisp, info.filename.rsplit("/", 1)[-1].lower(), ".py")
          except Exception:
            pass
      if not pkls:
        self.add("REVIEW", "model.pickle_archive_unknown", display, "ZIP 模型容器内未找到 data.pkl/pickle 成员，无法静态检查反序列化内容；按不可信处理")
      self.add("INFO", "model.pickle_archive", display, "PyTorch/ZIP 归档：成员 %d，pickle %d，代码/二进制成员 %d" % (len(infos), len(pkls), len(code_members)))

  def _analyze_pickle_bytes(self, data: bytes, display: str, truncated: bool = False) -> None:
    danger: list[str] = []
    unknown_called: list[str] = []
    legacy_ops: list[str] = []
    ext_persist: list[str] = []
    allow_calls = 0
    opcount = 0
    has_call = False
    last_global: tuple[str, int] | None = None
    str_stack: list[str] = []
    parse_error: str | None = None
    try:
      for op, arg, pos in pickletools.genops(data):
        opcount += 1
        if opcount > 2000000:
          parse_error = "指令数超过 200 万，已停止"
          break
        nm = op.name
        if nm in ("SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "STRING", "BINSTRING", "SHORT_BINSTRING"):
          if isinstance(arg, str):
            str_stack.append(arg)
            if len(str_stack) > 64:
              str_stack = str_stack[-64:]
        elif nm == "GLOBAL":
          g = " ".join(str(arg).split())
          last_global = (g, pos)
        elif nm == "STACK_GLOBAL":
          name = str_stack.pop() if str_stack else ""
          mod = str_stack.pop() if str_stack else ""
          last_global = ((mod + " " + name).strip(), pos)
        elif nm in ("REDUCE", "NEWOBJ", "NEWOBJ_EX", "OBJ"):
          has_call = True
          g = last_global[0] if last_global else ""
          kind = pickle_global_kind(g) if g else "unknown"
          at = last_global[1] if last_global else pos
          if kind == "danger":
            danger.append("%s@%d" % (g, at))
          elif kind == "allow":
            allow_calls += 1
          elif g:
            unknown_called.append("%s@%d" % (g, at))
          else:
            unknown_called.append("%s(目标未解析)@%d" % (nm, pos))
          if nm == "OBJ":
            legacy_ops.append("OBJ@%d" % pos)
        elif nm == "INST":
          has_call = True
          g = " ".join(str(arg).split())
          last_global = (g, pos)
          legacy_ops.append("INST %s@%d" % (g, pos))
          kind = pickle_global_kind(g) if g else "unknown"
          if kind == "danger":
            danger.append("%s@%d" % (g, pos))
          elif kind != "allow":
            unknown_called.append("%s@%d" % (g or "?", pos))
        elif nm in ("EXT1", "EXT2", "EXT4", "PERSID", "BINPERSID"):
          ext_persist.append("%s@%d" % (nm, pos))
        elif nm == "STOP":
          break
    except Exception as e:
      parse_error = "%s: %s" % (type(e).__name__, str(e)[:90])
    if danger:
      self.add("BLOCK", "model.pickle_dangerous_global", display,
          "pickle 含危险可调用对象（加载即可能执行命令/代码）：%s" % "; ".join(sorted(set(danger))[:5]))
    if ext_persist:
      self.add("BLOCK", "model.pickle_extension_persistent", display,
          "pickle 使用 copyreg 扩展码/PERSID 间接解析对象，可绕过白名单检查：%s" % ", ".join(ext_persist[:4]))
    if legacy_ops:
      self.add("REVIEW", "model.pickle_legacy_op", display, "pickle 使用旧式 INST/OBJ 操作码，需人工反汇编确认：%s" % ", ".join(legacy_ops[:4]))
    if unknown_called:
      self.add("REVIEW", "model.pickle_unknown_callable", display,
          "pickle 通过 REDUCE/NEWOBJ 调用非白名单可调用对象（可能执行代码；用 pickletools 人工反汇编核对）：%s" % "; ".join(sorted(set(unknown_called))[:5]))
    if parse_error:
      self.add("REVIEW", "model.pickle_parse_error", display, "pickle 静态解析失败（畸形/新协议/绕过扫描器手法；按不可信处理）：%s" % parse_error)
    if truncated and not (danger or parse_error):
      self.add("REVIEW", "model.pickle_truncated", display, "pickle 未完整解析（已截断），不能判定安全")
    if not (danger or ext_persist or legacy_ops or unknown_called or parse_error or truncated):
      self.add("INFO", "model.pickle_static_ok", display,
          "pickle 静态字节码：%d 条指令，白名单重建/容器调用 %d 次，未发现危险全局或未知调用；仍禁止加载不可信 pickle" % (opcount, allow_calls))

  # ---------- archives ----------
  def _check_archive_name(self, name: str, display: str) -> bool:
    if not isinstance(name, str):
      return False
    disp = display + "!" + clean_evidence(name, 90)
    norm = name.replace("\\", "/")
    bad: tuple[str, str] | None = None
    if "\x00" in name or any(ord(c) < 32 or ord(c) == 127 for c in name):
      bad = ("archive.control_name", "成员名含控制字符/NUL")
    elif RE_HIDDEN_BIDI.search(name) or RE_HIDDEN_TAG.search(name):
      bad = ("archive.hidden_name", "成员名含双向控制/隐藏标签字符，可伪装扩展名")
    elif RE_HIDDEN_ZW.search(name):
      self.add("REVIEW", "archive.zw_name", disp, "成员名含零宽字符", evidence=name)
    if bad is None:
      parts = [x for x in norm.split("/") if x not in ("", ".")]
      if norm.startswith("/") or norm.startswith("//") or re.match(r"^[A-Za-z]:", norm):
        bad = ("archive.absolute_path", "成员名为绝对路径/盘符路径")
      elif any(x == ".." for x in parts):
        bad = ("archive.path_traversal", "成员名含 ../ 路径穿越，解压可能写到目标目录之外")
      elif ":" in norm:
        bad = ("archive.ads_path", "成员名含冒号（Windows 备用数据流/非法路径）")
      elif any(x.split(".")[0].upper() in WIN_DEVICES for x in parts):
        bad = ("archive.windows_device", "成员名使用 Windows 保留设备名（CON/NUL/COM1 等）")
    if bad:
      self.add("BLOCK", bad[0], disp, bad[1], evidence=name)
      return False
    return True

  def _archive_symlink(self, target, display: str) -> None:
    if target is None:
      self.add("REVIEW", "archive.symlink", display, "归档内符号链接目标无法读取/加密；请勿直接解压")
      return
    t = target.decode("utf-8", "replace") if isinstance(target, bytes) else str(target)
    t = t.strip("\x00")
    norm = t.replace("\\", "/")
    if not norm:
      self.add("REVIEW", "archive.symlink", display, "归档内符号链接目标为空")
      return
    if (norm.startswith("/") or norm.startswith("//") or re.match(r"^[A-Za-z]:", norm)
        or any(x == ".." for x in norm.split("/")) or RE_HIDDEN_BIDI.search(t) or RE_HIDDEN_TAG.search(t)):
      self.add("BLOCK", "archive.symlink_escape", display,
          "归档内符号链接指向绝对路径/盘符或含 ../ 穿越（解压时可越界读写）", evidence=t[:160])
    else:
      self.add("REVIEW", "archive.symlink", display, "归档内含符号链接；未跟随，需人工确认链接目标", evidence=t[:160])

  def _scan_zip(self, fp: Path, display: str, size: int) -> None:
    self.stats["archives"] += 1
    try:
      zf = zipfile.ZipFile(fp)
    except (zipfile.BadZipFile, OSError, ValueError) as e:
      self.add("REVIEW", "archive.zip_invalid", display, "ZIP 归档无法解析（损坏/伪装）：%s" % str(e)[:100])
      return
    self._zip_members(zf, display, [MAX_ARCHIVE_TOTAL], 0)

  def _scan_zip_bytes(self, data: bytes, display: str, depth: int, budget: list[int]) -> None:
    self.stats["archives"] += 1
    try:
      zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError, ValueError) as e:
      self.add("REVIEW", "archive.zip_invalid", display, "内嵌 ZIP 无法解析：%s" % str(e)[:100])
      return
    self._zip_members(zf, display, budget, depth)

  def _zip_members(self, zf: zipfile.ZipFile, display: str, budget: list[int], depth: int) -> None:
    with zf:
      try:
        infos = zf.infolist()
      except Exception as e:
        self.add("REVIEW", "archive.zip_invalid", display, "ZIP 目录读取失败：%s" % type(e).__name__)
        return
      total_declared = sum(max(0, i.file_size) for i in infos)
      if len(infos) > MAX_ARCHIVE_MEMBERS:
        self.add("REVIEW", "archive.too_many_members", display,
            "归档成员 %d 个，超过上限，仅检查前 %d 个" % (len(infos), MAX_ARCHIVE_MEMBERS))
        infos = infos[:MAX_ARCHIVE_MEMBERS]
      if total_declared > 512 * 1024 * 1024:
        self.add("BLOCK", "archive.zip_bomb", display,
            "归档声明解压总量 %d MB（>512MB），疑似压缩炸弹；仅检查成员名，不解压" % (total_declared // (1024 * 1024)))
        for info in infos[:2000]:
          self._check_archive_name(info.filename, display)
        return
      for info in infos:
        mname = info.filename
        if info.is_dir():
          self._check_archive_name(mname, display)
          continue
        if not self._check_archive_name(mname, display):
          continue
        mdisp = display + "!" + clean_evidence(mname, 90)
        if info.flag_bits & 1:
          self.add("REVIEW", "archive.encrypted", mdisp, "归档成员已加密，无法静态检查")
          continue
        mode = (info.external_attr >> 16) & 0xFFFF
        if stat.S_ISLNK(mode):
          try:
            with zf.open(info) as mf:
              tgt = mf.read(1024)
          except Exception:
            tgt = None
          self._archive_symlink(tgt, mdisp)
          continue
        declared = max(0, info.file_size)
        if declared > MAX_ARCHIVE_TOTAL or declared > budget[0]:
          self.add("REVIEW", "archive.budget", mdisp, "归档成员过大或累计解压预算已用尽，未检查内容（declared=%d）" % declared)
          continue
        if declared > 20 * 1024 * 1024 and info.compress_size > 0 and declared / info.compress_size > 1000:
          self.add("BLOCK", "archive.zip_bomb", mdisp, "单成员压缩比超过 1000 且解压后超过 20MB，疑似压缩炸弹")
          continue
        budget[0] -= declared
        self._zip_member(zf, info, mname, mdisp, declared, budget, depth)

  def _zip_member(self, zf: zipfile.ZipFile, info: zipfile.ZipInfo, mname: str, mdisp: str,
          declared: int, budget: list[int], depth: int) -> None:
    lname = mname.rsplit("/", 1)[-1].lower()
    ext = Path(lname).suffix.lower()
    if lname in ("sitecustomize.py", "usercustomize.py"):
      self.add("BLOCK", "archive.python_startup_hook", mdisp,
          "归档含 Python 启动钩子模块（%s）：解包到 site-packages/搜索路径后解释器启动会自动导入执行" % lname)
    try:
      with zf.open(info) as mf:
        head = mf.read(16)
    except Exception as e:
      self.add("REVIEW", "archive.member_unreadable", mdisp, "成员无法解压读取（加密/损坏/畸形）：%s" % type(e).__name__)
      return
    known_nontext = (ext in MODEL_EXTS or ext in PICKLE_EXTS or ext in BINARY_EXTS or ext in ARCHIVE_EXTS
            or ext in UNSUPPORTED_ARCHIVE_EXTS or ext == ".tar" or ext in (".jar",))
    is_text = (ext in TEXT_EXTS or ext in TEMPLATE_EXTS or lname in TEXT_NAMES
         or lname.startswith(("readme", "license", "changelog")))
    if not is_text and not known_nontext and ext != ".pth" and is_probably_text(head):
      is_text = True
    if is_text:
      remain = MAX_TEXT_TOTAL - self._text_total
      if remain <= 0:
        if not self._text_budget_hit:
          self._text_budget_hit = True
          self.add("REVIEW", "coverage.text_budget", mdisp, "文本扫描总量超过 %d MB 预算，未读取归档成员" % (MAX_TEXT_TOTAL // (1024 * 1024)))
          self.mark_incomplete("文本扫描总量达到 %d MB 上限" % (MAX_TEXT_TOTAL // (1024 * 1024)))
        return
      cap = min(declared, self.max_text_file, remain)
      try:
        with zf.open(info) as mf:
          data = mf.read(cap + 1)
      except Exception as e:
        self.add("REVIEW", "archive.member_unreadable", mdisp, "文本成员读取失败：%s" % type(e).__name__)
        return
      truncated = declared > cap or len(data) > cap
      data = data[:cap]
      self.stats["text_files"] += 1
      self.stats["text_bytes"] += len(data)
      self._text_total += len(data)
      if truncated:
        self.add("REVIEW", "coverage.text_truncated", mdisp,
            "归档文本成员超过单文件/总量上限，仅扫描前 %d KB；可用 --max-text-mb 提高" % (len(data) // 1024))
      self._scan_text_content(self._decode(data), mdisp, lname, ext)
      return
    try:
      with zf.open(info) as mf:
        data = mf.read(declared + 1)
    except Exception as e:
      self.add("REVIEW", "archive.member_unreadable", mdisp, "成员解压读取失败（加密/损坏/压缩炸弹）：%s" % type(e).__name__)
      return
    if len(data) != declared:
      self.add("REVIEW", "archive.size_mismatch", mdisp, "成员实际解压大小与目录声明不一致（%d vs %d）" % (len(data), declared))
      data = data[:declared]
    self._scan_virtual(mname, data, mdisp, depth, budget)

  def _looks_like_safetensors_bytes(self, data: bytes) -> bool:
    if len(data) < 10:
      return False
    n = struct.unpack("<Q", data[:8])[0]
    return 0 < n <= min(100 * 1024 * 1024, len(data) - 9) and data[8:8 + min(n, 64)].lstrip().startswith(b"{")

  def _scan_virtual(self, name: str, data: bytes, display: str, depth: int, budget: list[int]) -> None:
    lname = name.rsplit("/", 1)[-1].lower()
    ext = Path(lname).suffix.lower()
    head = data[:16]
    if not data:
      return
    if len(data) <= 128 * 1024 * 1024:
      digest = hashlib.sha256(data).hexdigest()
      if digest in BAD_HASHES:
        self.add("BLOCK", "hash.known_malicious", display, "成员 SHA-256 命中已知恶意载荷：%s" % BAD_HASHES[digest], evidence=digest)
    if lname in ("sitecustomize.py", "usercustomize.py"):
      self.add("BLOCK", "archive.python_startup_hook", display,
          "归档含 Python 启动钩子模块（%s）：解包到 site-packages/搜索路径后解释器启动会自动导入执行" % lname)
    if ext == ".keras":
      self._scan_keras_bytes(data, display)
      return
    if ext == ".gguf" or head.startswith(b"GGUF"):
      self._scan_gguf_stream(io.BytesIO(data), display, len(data))
      return
    if ext == ".safetensors" or (ext == ".bin" and self._looks_like_safetensors_bytes(data)):
      self._scan_safetensors_stream(io.BytesIO(data), display, len(data))
      return
    if head.startswith(b"7z\xbc\xaf'\x1c"):
      if ext in PICKLE_EXTS:
        self.stats["models"] += 1
        self.add("REVIEW", "model.pickle_7z", display, "归档内 7z 模型容器无法由标准库静态解析；不要用 torch.load 直接加载")
      else:
        self.add("REVIEW", "archive.unsupported_format", display, "归档内 7z 成员未解析")
      return
    if ext in (".h5", ".hdf5"):
      self.stats["models"] += 1
      self.add("REVIEW", "model.hdf5_legacy", display, "旧式 HDF5 模型可携带 Lambda/自定义对象并在加载时执行；需隔离核验")
      return
    if ext == ".onnx":
      self.stats["models"] += 1
      self.add("REVIEW", "model.onnx_unparsed", display, "未解析 ONNX protobuf 计算图/自定义算子；需核对来源与外部数据索引")
      self._probe_binary_bytes(data, display)
      return
    if ext in (".msgpack", ".ggml", ".ggmf", ".ggjt", ".tflite"):
      self.stats["models"] += 1
      self.add("REVIEW", "model.legacy_or_opaque", display, "旧式/不透明模型格式无法完整静态审查")
      return
    if lname.endswith(".pth") and ext in PICKLE_EXTS and is_probably_text(data[:4096]):
      self.add("BLOCK", "archive.pth_startup_hook", display,
          "归档含文本 .pth 启动钩子（pip 安装到 site-packages 后，Python 启动可能自动执行其中 import 行）")
      self._scan_text_content(self._decode(data[:self.max_text_file]), display + "#pth", lname, ".py")
      return
    if ext in PICKLE_EXTS or (ext == ".bin" and (head[:1] == b"\x80" or head[:4] in (b"PK\x03\x04", b"PK\x05\x06"))):
      self._scan_pickle_bytes(data, display)
      return
    if ext in (".zip", ".whl", ".jar") or head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
      if depth >= 1:
        self.add("REVIEW", "archive.nested_depth", display, "嵌套归档超过 1 层，未继续解包")
        return
      self.add("REVIEW", "archive.nested", display, "归档内含嵌套压缩包，已递归扫描 1 层；需确认嵌套用途")
      self._scan_zip_bytes(data, display, depth + 1, budget)
      return
    if ext in ARCHIVE_EXTS or ext == ".tar" or head[:2] == b"\x1f\x8b" or head[:3] == b"BZh" or head[:6] == b"\xfd7zXZ\x00":
      self.add("REVIEW", "archive.nested_unparsed", display, "归档内含压缩流/tar 成员，未自动解包；请提取后在隔离目录单独扫描")
      return
    if ext == ".bin":
      self.stats["models"] += 1
      self.add("REVIEW", "model.raw_bin", display, "未知 .bin 文件：不是 safetensors/pickle/ZIP，无法静态判定；禁止直接加载")
      self._probe_binary_bytes(data, display)
      return
    if ext in BINARY_EXTS or head.startswith(BIN_MAGICS):
      self.stats["binary_files"] += 1
      self.add("REVIEW", "archive.executable_member", display, "归档内含可执行/二进制成员；静态无法确认行为，禁止直接运行")
      self._probe_binary_bytes(data, display)
      return
    if ext in TEXT_EXTS or ext in TEMPLATE_EXTS or lname in TEXT_NAMES or is_probably_text(data[:4096]):
      cap = min(len(data), self.max_text_file)
      self.stats["text_files"] += 1
      self.stats["text_bytes"] += cap
      self._text_total += cap
      if len(data) > cap:
        self.add("REVIEW", "coverage.text_truncated", display, "归档内文本成员超过单文件上限，仅扫描开头 %d KB" % (cap // 1024))
      self._scan_text_content(self._decode(data[:cap]), display, lname, ext)
      return
    self.add("REVIEW", "archive.unknown_binary", display, "归档内含未知二进制成员，无法静态审查类型")
    self._probe_binary_bytes(data, display)

  def _scan_tar(self, fp: Path, display: str, size: int) -> None:
    self.stats["archives"] += 1
    try:
      tf = tarfile.open(fp, "r:*")
    except (tarfile.TarError, OSError, EOFError) as e:
      self.add("REVIEW", "archive.unsupported_or_invalid", display,
          "无法作为 tar/压缩归档只读解析（普通 gzip/bz2/xz 需手动在隔离目录解压后扫描）：%s" % str(e)[:90])
      return
    budget = [MAX_ARCHIVE_TOTAL]
    count = 0
    with tf:
      try:
        for member in tf:
          count += 1
          if count > MAX_ARCHIVE_MEMBERS:
            self.add("REVIEW", "archive.too_many_members", display, "tar 成员超过上限 %d，未继续检查" % MAX_ARCHIVE_MEMBERS)
            break
          mname = member.name
          if not self._check_archive_name(mname, display):
            continue
          mdisp = display + "!" + clean_evidence(mname, 90)
          if member.issym() or member.islnk():
            self._archive_symlink(member.linkname.encode("utf-8", "replace"), mdisp)
            continue
          if not member.isfile():
            continue
          if getattr(member, "sparse", None) is not None:
            self.add("REVIEW", "archive.tar_sparse", mdisp, "tar 稀疏文件成员，难以可靠核验解压后内容")
            continue
          declared = max(0, member.size)
          if declared > MAX_ARCHIVE_TOTAL or declared > budget[0]:
            self.add("REVIEW", "archive.budget", mdisp, "tar 成员过大或累计解压预算已用尽，未检查内容（declared=%d）" % declared)
            continue
          budget[0] -= declared
          try:
            fobj = tf.extractfile(member)
          except (tarfile.TarError, OSError, EOFError) as e:
            self.add("REVIEW", "archive.member_unreadable", mdisp, "tar 成员读取失败：%s" % type(e).__name__)
            continue
          if fobj is None:
            continue
          lname = mname.rsplit("/", 1)[-1].lower()
          ext = Path(lname).suffix.lower()
          known_nontext = (ext in MODEL_EXTS or ext in PICKLE_EXTS or ext in BINARY_EXTS or ext in ARCHIVE_EXTS
                  or ext in UNSUPPORTED_ARCHIVE_EXTS or ext == ".tar" or ext == ".jar")
          with fobj:
            head = fobj.read(16)
            is_text = (ext in TEXT_EXTS or ext in TEMPLATE_EXTS or lname in TEXT_NAMES
                 or lname.startswith(("readme", "license", "changelog")))
            if not is_text and not known_nontext and ext != ".pth" and is_probably_text(head):
              is_text = True
            if is_text:
              remain = MAX_TEXT_TOTAL - self._text_total
              if remain <= 0:
                if not self._text_budget_hit:
                  self._text_budget_hit = True
                  self.add("REVIEW", "coverage.text_budget", mdisp, "文本扫描总量超过预算，未读取 tar 成员")
                  self.mark_incomplete("文本扫描总量达到上限")
                continue
              cap = min(declared, self.max_text_file, remain)
              data = head + fobj.read(max(0, cap - len(head)) + 1)
              truncated = declared > cap or len(data) > cap
              data = data[:cap]
              self.stats["text_files"] += 1
              self.stats["text_bytes"] += len(data)
              self._text_total += len(data)
              if truncated:
                self.add("REVIEW", "coverage.text_truncated", mdisp, "tar 文本成员超过上限，仅扫描开头 %d KB" % (len(data) // 1024))
              self._scan_text_content(self._decode(data), mdisp, lname, ext)
            else:
              data = head + fobj.read(max(0, declared - len(head)) + 1)
              if len(data) != declared:
                self.add("REVIEW", "archive.size_mismatch", mdisp, "tar 成员实际大小与声明不一致（%d vs %d）" % (len(data), declared))
                data = data[:declared]
              self._scan_virtual(mname, data, mdisp, 0, budget)
      except (tarfile.TarError, OSError, EOFError) as e:
        self.add("REVIEW", "archive.tar_invalid", display, "tar 归档在中途无法继续解析：%s" % str(e)[:90])

  # ---------- opaque binaries ----------
  def _probe_binary_bytes(self, data: bytes, display: str, note: str = "") -> None:
    chunk = data[:MAX_BINARY_PROBE]
    try:
      a = [m.group(0).decode("latin1") for m in re.finditer(rb"[ -~]{5,}", chunk)][:4000]
      b = [m.group(0).decode("utf-16le", "ignore") for m in re.finditer(rb"(?:[ -~]\x00){5,}", chunk)][:1000]
    except Exception:
      return
    strings = "\n".join(a + b)
    if not strings:
      return
    self._check_iocs(strings, display, "（二进制内嵌字符串）" + note)
    for rule, rx, msg in (
      ("binary.embedded_command", RE_DL_EXEC, "二进制内嵌字符串含下载后写入可执行文件/启动命令"),
      ("binary.embedded_command", RE_PIPE_SHELL, "二进制内嵌字符串含下载并管道给 shell 的命令"),
      ("binary.embedded_command", RE_PS_ENC, "二进制内嵌字符串含编码/隐藏窗口 PowerShell 命令"),
      ("binary.embedded_command", RE_TAMPER, "二进制内嵌字符串含关闭防护/清除日志等命令"),
      ("binary.embedded_command", RE_REVERSE_SHELL, "二进制内嵌字符串含反弹 shell 特征"),
    ):
      m = rx.search(strings)
      if m:
        self.add("BLOCK", rule, display, msg, evidence=strings[max(0, m.start() - 40): m.end() + 60])
        break
    m = RE_IP_URL.search(strings) if _has_ip_url_shape(strings) else None
    if m:
      self.add("REVIEW", "binary.ip_url", display, "二进制内嵌字符串含公网 IP URL，需确认通信对象", evidence=m.group(0))
    m = RE_WEBHOOK.search(strings)
    if m:
      self.add("REVIEW", "binary.anonymous_channel", display, "二进制内嵌字符串含 webhook/onion 匿名通道", evidence=strings[max(0, m.start() - 40): m.end() + 60])

  def _probe_binary_file(self, fp: Path, display: str, size: int) -> None:
    try:
      with fp.open("rb") as f:
        data = f.read(MAX_BINARY_PROBE)
    except OSError as e:
      self.add("REVIEW", "coverage.unreadable", display, "无法读取二进制：%s" % e)
      return
    self._probe_binary_bytes(data, display)
    if size > MAX_BINARY_PROBE:
      self.add("INFO", "binary.probe_prefix", display, "仅提取前 %d KB 可打印字符串；其余 %d KB 未检查" % (MAX_BINARY_PROBE // 1024, (size - MAX_BINARY_PROBE) // 1024))

  def _handle_binary_file(self, fp: Path, display: str, lname: str, ext: str, size: int) -> None:
    self.stats["binary_files"] += 1
    if self.kind == "skill":
      self.add("REVIEW", "skill.binary_member", display, "skill 内捆绑二进制/字节码文件（%d 字节）：无法人工审阅，正常 skill 不应需要" % size)
    elif self.kind == "model" and ext in EXEC_EXTS:
      self.add("REVIEW", "model.bundled_executable", display, "模型目录内含可执行/字节码文件（%d 字节），加载流程可能执行它" % size)
    elif self._opaque_notes < 20:
      self._opaque_notes += 1
      self.add("INFO", "binary.opaque", display, "不透明二进制（%d 字节）：仅检查前 512KB 可打印字符串，无法证明安全" % size)
    elif self._opaque_notes == 20:
      self._opaque_notes += 1
      self.add("INFO", "binary.opaque_more", display, "二进制文件超过 20 个，后续仅做字符串探测不再逐条提示")
    self._probe_binary_file(fp, display, size)

  # ---------- report / CLI ----------
  def report(self) -> dict:
    verdict = self.verdict()
    order = {"BLOCK": 0, "REVIEW": 1, "INFO": 2}
    findings = sorted(self.findings, key=lambda f: (order[f["severity"]], f["path"], f.get("line", 0), f["rule"]))
    counts = {"BLOCK": 0, "REVIEW": 0, "INFO": 0}
    for f in findings:
      counts[f["severity"]] += 1
    notes = list(self.incomplete)
    for n in self._coverage_notes:
      if n not in notes:
        notes.append(n)
    return {
      "schema": "safe-install-scan/v1",
      "scanner_version": SCANNER_VERSION,
      "verdict": verdict,
      "exit_code": EXIT_CODES[verdict],
      "kind": self.kind,
      "target": str(self.target),
      "stats": self.stats,
      "counts": counts,
      "findings": findings,
      "notes": notes,
      "limits": {"max_files": self.max_files, "max_text_file_bytes": self.max_text_file,
           "max_text_total_bytes": MAX_TEXT_TOTAL, "max_archive_total_bytes": MAX_ARCHIVE_TOTAL,
           "max_findings": MAX_FINDINGS, "deep_weights": self.deep_weights},
      "disclaimer": "只读静态扫描，不执行/不加载目标；PASS 不等于安全证明，安装前仍需核对来源、版本、权限与差异。",
    }


def format_human(rep: dict) -> str:
  lines = [
    "=== safe-install 只读静态扫描 v%s ===" % rep.get("scanner_version", SCANNER_VERSION),
    "结论: %s (退出码 %d)    类型: %s" % (rep["verdict"], rep["exit_code"], rep["kind"]),
    "目标: %s" % rep["target"],
  ]
  if "stats" in rep:
    s = rep["stats"]
    lines.append("统计: 文件 %d / 文本 %d (%.1f KB) / 归档 %d / 模型 %d / 二进制 %d / 符号链接 %d" % (
      s["files"], s["text_files"], s["text_bytes"] / 1024.0, s["archives"], s["models"], s["binary_files"], s["symlinks"]))
    lines.append("发现: BLOCK %d / REVIEW %d / INFO %d" % (rep["counts"]["BLOCK"], rep["counts"]["REVIEW"], rep["counts"]["INFO"]))
    if rep["findings"]:
      lines.append("")
      for f in rep["findings"]:
        loc = f["path"] + ((":" + str(f["line"])) if "line" in f else "")
        lines.append("  [%s] %-36s %s" % (f["severity"], f["rule"], loc))
        lines.append("      %s" % f["message"])
        if f.get("evidence"):
          lines.append("      证据: %s" % f["evidence"])
    if rep.get("notes"):
      lines.append("")
      lines.append("覆盖/限制说明:")
      for n in rep["notes"]:
        lines.append("  - %s" % n)
  if rep.get("error"):
    lines.append("错误: %s" % rep["error"])
  prompt = {"PASS": "可进入人工来源核对与隔离安装流程；PASS 不是安全证明。",
       "REVIEW": "不要直接安装：逐条核对发现与来源；无法解释清楚则拒绝。",
       "BLOCK": "禁止安装/运行/加载；保留证据，按事故响应处理。",
       "ERROR": "扫描未完成：修正输入或按不可信处理，绝不能当成 PASS。"}.get(rep["verdict"], "")
  lines.append("")
  lines.append("提示: " + prompt)
  lines.append("      下载/解包/安装前不要执行目标中的脚本、安装钩子、构建步骤或模型代码。")
  return "\n".join(lines)


def format_sarif(rep: dict) -> str:
  """SARIF 2.1.0 for GitHub code scanning / CI annotations."""
  level = {"BLOCK": "error", "REVIEW": "warning", "INFO": "note"}
  findings = rep.get("findings") or []
  rule_ids = sorted({f["rule"] for f in findings})
  rule_index = {r: i for i, r in enumerate(rule_ids)}
  rules = [{"id": r, "name": r, "shortDescription": {"text": r}} for r in rule_ids]
  results = []
  uri_prefix = ""
  try:
    tp = Path(str(rep.get("target", "")))
    if tp.is_dir():
      if tp.is_absolute():
        try:
          rel_t = tp.resolve().relative_to(Path.cwd().resolve()).as_posix()
        except ValueError:
          rel_t = ""
      else:
        rel_t = tp.as_posix()
      if rel_t not in ("", "."):
        uri_prefix = rel_t.rstrip("/") + "/"
  except (OSError, ValueError):
    uri_prefix = ""
  for f in findings:
    uri = str(f.get("path", "")).replace("\\", "/")
    if uri_prefix and not uri.startswith(("/", "../")) and not re.match(r"^[A-Za-z]:/", uri):
      uri = uri_prefix + uri
    phys = {"artifactLocation": {"uri": uri}}
    try:
      ln = int(f.get("line") or 0)
    except (TypeError, ValueError):
      ln = 0
    if ln > 0:
      phys["region"] = {"startLine": ln}
    props = {"severity": f.get("severity", "INFO")}
    if f.get("evidence"):
      props["evidence"] = f["evidence"]
    results.append({
      "ruleId": f["rule"],
      "ruleIndex": rule_index[f["rule"]],
      "level": level.get(f.get("severity", "INFO"), "note"),
      "message": {"text": "[%s] %s" % (f.get("severity", "INFO"), f.get("message", ""))},
      "locations": [{"physicalLocation": phys}],
      "properties": props,
    })
  notes = [{"level": "note", "message": {"text": str(n)}} for n in (rep.get("notes") or [])]
  invocation = {"executionSuccessful": rep.get("verdict") != "ERROR",
          "exitCode": rep.get("exit_code", 1)}
  if notes:
    invocation["toolExecutionNotifications"] = notes
  log = {
    "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
    "version": "2.1.0",
    "runs": [{
      "tool": {"driver": {"name": "safe-install", "version": rep.get("scanner_version", SCANNER_VERSION), "rules": rules}},
      "results": results,
      "invocations": [invocation],
      "properties": {"verdict": rep.get("verdict"), "kind": rep.get("kind"), "target": rep.get("target")},
    }],
  }
  return json.dumps(log, ensure_ascii=False, indent=2)


def _emit_report(rep: dict, as_json: bool, as_sarif: bool) -> None:
  if as_sarif:
    print(format_sarif(rep))
  elif as_json:
    print(json.dumps(rep, ensure_ascii=False, indent=2))
  else:
    print(format_human(rep))


class SafeArgumentParser(argparse.ArgumentParser):
  def error(self, message):
    self.print_usage(sys.stderr)
    sys.stderr.write("参数错误: %s\n" % message)
    raise SystemExit(1)


def main(argv: list[str] | None = None) -> int:
  for stream in (sys.stdout, sys.stderr):
    try:
      stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
      pass
  p = SafeArgumentParser(
    prog="safe_install_check.py",
    description="safe-install 只读静态扫描器：绝不执行/加载被检对象。退出码 0=PASS 1=ERROR 2=REVIEW 3=BLOCK。",
  )
  p.add_argument("--version", action="version", version="safe-install static scanner %s" % SCANNER_VERSION)
  p.add_argument("target", help="隔离目录、模型文件或压缩包路径（只读，不会修改目标）")
  p.add_argument("--kind", choices=["auto", "skill", "plugin", "software", "model", "archive"], default="auto",
         help="覆盖对象类型自动判断")
  fmt = p.add_mutually_exclusive_group()
  fmt.add_argument("--json", action="store_true", help="输出 JSON 报告")
  fmt.add_argument("--sarif", action="store_true", help="输出 SARIF 2.1.0 报告（供 GitHub code scanning / CI 使用）")
  p.add_argument("--deep-weights", action="store_true", help="全量扫描 Q8_0 权重块（慢，大模型慎用）")
  p.add_argument("--max-files", type=int, default=MAX_FILES, help="最多枚举文件数（默认 %d）" % MAX_FILES)
  p.add_argument("--max-text-mb", type=float, default=4.0, help="单个文本文件扫描上限 MB（默认 4；超出会标记 REVIEW）")
  args = p.parse_args(argv)
  per_file = max(64 * 1024, int(args.max_text_mb * 1024 * 1024))
  sc = Scanner(args.target, kind=args.kind, deep_weights=args.deep_weights,
        max_files=max(1, args.max_files), max_text_file=per_file)
  try:
    sc.run()
  except ScanError as e:
    err = {"schema": "safe-install-scan/v1", "scanner_version": SCANNER_VERSION, "verdict": "ERROR", "exit_code": 1,
       "kind": sc.kind, "target": args.target, "error": str(e), "findings": [], "notes": []}
    _emit_report(err, args.json, args.sarif)
    return 1
  except Exception as e:
    if os.environ.get("SAFE_INSTALL_DEBUG"):
      raise
    err = {"schema": "safe-install-scan/v1", "scanner_version": SCANNER_VERSION, "verdict": "ERROR", "exit_code": 1,
       "kind": sc.kind, "target": args.target,
       "error": "扫描器内部错误：%s: %s" % (type(e).__name__, str(e)[:160]), "findings": [], "notes": []}
    _emit_report(err, args.json, args.sarif)
    return 1
  rep = sc.report()
  _emit_report(rep, args.json, args.sarif)
  return EXIT_CODES[rep["verdict"]]


if __name__ == "__main__":
  raise SystemExit(main())


