/*
 * solver.c - Reverse-engineer one mystery cache.
 *
 * Geometry is determined with retention tests. Replacement policy is
 * identified by comparing complete probe signatures with software models
 * of LRU and FIFO; repeated trials make a RANDOM false match negligible.
 */
#include "solver.h"

#define MAX_E 16
#define POLICY_TRIALS 48

static int expected_lru[MAX_E];
static int expected_fifo[MAX_E];

/* Model one access for the policy-signature experiment. */
static int model_access(int tag,int E,int policy,int tags[MAX_E],
                        int lru_time[MAX_E],int fifo_time[MAX_E],int clock)
{
    int i;
    int invalid=-1;
    int victim=0;

    for(i=0;i<E;i++){
        if(tags[i]==tag){
            if(policy==POLICY_LRU)
                lru_time[i]=clock;
            return 1;
        }
        if(tags[i]<0&&invalid<0)
            invalid=i;
    }
    if(invalid>=0){
        victim=invalid;
    }else{
        for(i=1;i<E;i++){
            if(policy==POLICY_LRU){
                if(lru_time[i]<lru_time[victim])
                    victim=i;
            }else if(fifo_time[i]<fifo_time[victim])
                victim=i;
        }
    }
    tags[victim]=tag;
    lru_time[victim]=clock;
    fifo_time[victim]=clock;
    return 0;
}

static void build_signature(int E,int policy,int output[MAX_E])
{
    int tags[MAX_E];
    int lru_time[MAX_E];
    int fifo_time[MAX_E];
    int clock=0;
    int i;

    for(i=0;i<E;i++){
        tags[i]=-1;
        lru_time[i]=0;
        fifo_time[i]=0;
    }
    for(i=0;i<E;i++)
        model_access(i,E,policy,tags,lru_time,fifo_time,++clock);
    model_access(0,E,policy,tags,lru_time,fifo_time,++clock);
    model_access(E,E,policy,tags,lru_time,fifo_time,++clock);
    for(i=0;i<E;i++)
        output[i]=model_access(i,E,policy,tags,lru_time,fifo_time,++clock);
}

/*
 * Return how many of the equally spaced blocks can coexist, saturating at
 * 33. If more blocks than the capacity were loaded, at least one is absent
 * and the replay cannot consist entirely of hits, even for RANDOM.
 */
static int measure_capacity(int b,int s)
{
    int n;
    int i;
    int all_hit;
    uint32_t stride=(uint32_t)1<<(b+s);

    for(n=1;n<=33;n++){
        cache_flush();
        for(i=0;i<n;i++)
            cache_load((uint32_t)i*stride);
        all_hit=1;
        for(i=0;i<n;i++){
            if(!cache_load((uint32_t)i*stride)){
                all_hit=0;
                break;
            }
        }
        if(!all_hit)
            return n-1;
    }
    return 33;
}

void solve(void)
{
    int b=0;
    int s=9;
    int E=1;
    int write_allocate;
    int policy=POLICY_LRU;
    int candidate;
    int capacity=0;
    int previous=-1;
    int i;
    int trial;
    int hit;
    int match_lru;
    int match_fifo;
    int lru_matches=0;
    int fifo_matches=0;
    uint32_t stride;

    /* The first power-of-two offset that misses reveals the block size. */
    cache_flush();
    cache_load(0);
    while(b<7&&cache_load((uint32_t)1<<b))
        b++;

    /*
     * At the true s, all addresses i*2^(b+s) share one set. At s-1 they
     * use two sets and have twice the capacity. At s+1 they still share
     * one set. Thus the start of the first non-saturated plateau is s.
     */
    for(candidate=1;candidate<=10;candidate++){
        capacity=measure_capacity(b,candidate);
        if(previous>=0&&capacity==previous&&capacity<=MAX_E){
            s=candidate-1;
            E=capacity;
            break;
        }
        previous=capacity;
    }

    /* A store miss allocates exactly when the following load hits. */
    cache_flush();
    cache_store(0);
    write_allocate=cache_load(0);

    if(E>1){
        build_signature(E,POLICY_LRU,expected_lru);
        build_signature(E,POLICY_FIFO,expected_fifo);
        stride=(uint32_t)1<<(b+s);
        for(trial=0;trial<POLICY_TRIALS;trial++){
            cache_flush();
            for(i=0;i<E;i++)
                cache_load((uint32_t)i*stride);
            cache_load(0);
            cache_load((uint32_t)E*stride);
            match_lru=1;
            match_fifo=1;
            for(i=0;i<E;i++){
                hit=cache_load((uint32_t)i*stride);
                if(hit!=expected_lru[i])
                    match_lru=0;
                if(hit!=expected_fifo[i])
                    match_fifo=0;
            }
            lru_matches+=match_lru;
            fifo_matches+=match_fifo;
        }
        if(lru_matches==POLICY_TRIALS&&fifo_matches<POLICY_TRIALS)
            policy=POLICY_LRU;
        else if(fifo_matches==POLICY_TRIALS&&lru_matches<POLICY_TRIALS)
            policy=POLICY_FIFO;
        else
            policy=POLICY_RANDOM;
    }
    report(b,s,E,policy,write_allocate);
}