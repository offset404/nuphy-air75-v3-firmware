"""Separate unmodified images from alternative lighting table fixtures."""
import edges,more,gatt,roles
def run(a,b,d):
    import sweep,inputs,numeric
    edges.run(a,b,d)
    sweep.run(a,b)
    inputs.run(a,b)
    numeric.run(a,b)
    gatt.run(a,b,d)
    for test in (roles.roles,more.gauge,more.integers,more.divide):
        print('PASS',test.__name__,test([edges.init(a),edges.init(b)]),flush=True)
def alternate(a,b,d):
    import transition
    transition.run(a,b)
    for test in (more.layout,more.multilight):
        print('PASS alternate',test.__name__,test([edges.init(a),edges.init(b)]),flush=True)
