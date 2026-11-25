; disp-0 / short-branch regression (R3 S3-a, 2026-11-24):
; a branch to the immediately following instruction must come out
; as the W form with displacement 2, never as bare 6000 (whose 0
; byte the 68000 reads as "16-bit displacement follows").
        ORG     $1000
        BRA     NEXT
NEXT    MOVEQ   #1,D0
        BNE     NEXT2
NEXT2   MOVEQ   #2,D0
        BRA.S   SKIP
        MOVEQ   #9,D0
SKIP    MOVEQ   #3,D0
LOOP    BRA     LOOP
        BRA     FAR
        DS.W    100
FAR     RTS
        END
