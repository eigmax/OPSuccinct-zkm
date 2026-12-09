// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;
import {KoalaBear as F} from "./KoalaBear.sol";
import {NativeClosingMath as M} from "./NativeClosingMath.sol";
import {INativeClosingEvaluator} from "./INativeClosingEvaluator.sol";

/// Auxiliary deterministic closing arithmetic, not a proof verifier. The full
/// entry computes all requests on chain and the WHIR tail pins this runtime.
contract NativeClosingEvaluator is INativeClosingEvaluator {
    error InvalidClosingInput();

    function evaluate(uint256[] calldata randomness,uint256[] calldata finalPoly,uint256[] calldata requests)
        external pure returns(uint256 total) {
        uint256 length=finalPoly.length;
        if(length==0 || length&(length-1)!=0)revert InvalidClosingInput();
        uint256 finalLog;
        while(length>1){length>>=1;++finalLog;}
        if(finalLog>24 || randomness.length>24-finalLog)revert InvalidClosingInput();
        for(uint256 i;i<randomness.length;++i)if(!F.canonical(randomness[i]))revert InvalidClosingInput();
        for(uint256 i;i<finalPoly.length;++i)if(!F.canonical(finalPoly[i]))revert InvalidClosingInput();
        uint256[] memory r=randomness;uint256[] memory polynomial=finalPoly;
        uint256[] memory widePolynomial=M.preparePolynomial(polynomial);
        uint256[][] memory caches=new uint256[][](r.length+1);uint256 prepared;
        uint256 cursor;
        while(cursor<requests.length){
            // Header: coefficient in bits 0..159, variable count in 160..167,
            // monomial flag at 168, base point in 192..223; other bits zero.
            uint256 header=requests[cursor++];uint256 coeff=uint160(header);
            uint256 vars=uint8(header>>160);bool monomial=(header>>168)&1!=0;
            uint256 x=uint32(header>>192);
            if(header>>224!=0 || (header>>169)&0x7fffff!=0 || !F.canonical(coeff)
                || vars<finalLog || vars>r.length+finalLog)revert InvalidClosingInput();
            uint256 k=vars-finalLog;uint256 factor;uint256 evaluation;
            if(monomial){
                if(x>=F.P)revert InvalidClosingInput();
                if(prepared&(1<<k)==0){caches[k]=M.prepare(r,k);prepared|=1<<k;}
                uint256 finalX;
                (factor,finalX)=M.evaluate(caches[k],k,x);
                evaluation=M.hornerPrepared(widePolynomial,finalX);
            }else{
                if(x!=0 || vars>requests.length-cursor)revert InvalidClosingInput();
                (factor,evaluation)=_affine(r,polynomial,requests[cursor:cursor+vars],k,finalLog);
                cursor+=vars;
            }
            total=F.add(total,F.mul(coeff,F.mul(factor,evaluation)));
        }
    }

    /// Affine request: eq(point, randomness suffix) times the multilinear final
    /// polynomial at the remaining coordinates. A separate frame keeps the
    /// request loop within the via-IR stack limit.
    function _affine(uint256[] memory r,uint256[] memory polynomial,uint256[] calldata coordinates,uint256 k,uint256 finalLog)
        private pure returns(uint256 factor,uint256 evaluation) {
        uint256[] memory point=new uint256[](coordinates.length);
        for(uint256 j;j<coordinates.length;++j){
            uint256 value=coordinates[j];
            if(!F.canonical(value))revert InvalidClosingInput();
            point[j]=value;
        }
        factor=1;
        for(uint256 j;j<k;++j){
            uint256 y=r[r.length-k+j];
            // eq(point,y) = (1-y) + (2*y-1)*point.
            factor=F.mul(factor,F.add(F.sub(1,y),F.mul(point[j],F.sub(F.add(y,y),1))));
        }
        evaluation=F.mle(polynomial,F.slice(point,k,finalLog));
    }
}
