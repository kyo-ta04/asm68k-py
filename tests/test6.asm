; DBcc family + DBRA alias + BHS/BLO aliases (2026-11-29,
; WANTED.md).  Hand-checked encodings: DBcc = 0x50C8 with the
; condition at bits 11-8 and the register at bits 2-0, then a
; 16-bit displacement from pc+2.  DBRA D0 = 51C8, DBEQ D7 =
; 57CF, DBGT D3 = 5ECB, DBF D1 = 51C9.  BHS = BCC (0x64..),
; BLO = BCS (0x65..).
        ORG     $1000
LOOP    NOP
        DBRA    D0,LOOP
        DBEQ    D7,LOOP
        DBGT    D3,LOOP
        BHS     FWD
        BLO     FWD
FWD     NOP
        DBF     D1,FWD
        RTS
